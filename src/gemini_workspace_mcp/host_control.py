"""Persistent host admission and native lifecycle coordination; never a background worker."""
import asyncio
import hashlib
import json
import re
import time
import uuid
import weakref
from datetime import timedelta
from pathlib import Path

from .capabilities import CredentialFile, reject_secret
from .approval_policy import validate_rules
from .host_policy import ALLOWED_MODELS
from .native_approval import NativeApprovalMixin
from .installation_tool import load_installation_tool
from .unsent_recovery import UnsentRecoveryMixin
from .policy import Fault, identifier, integer, now, text, timestamp
from .prompts import prepare_prompt, read_text_file
from .store import canonical
from .workspace import Workspace

ACTIVE = ('preparing', 'prepared', 'sending', 'running', 'submission_unknown', 'recovery_required')
TERMINAL = ('failed', 'cancelled', 'expired', 'stopped', 'creation_failed')


class HostController(NativeApprovalMixin, UnsentRecoveryMixin):
    def __init__(self, store, policy, helper, recover_on_start=True):
        self.store, self.policy, self.helper = store, policy, helper
        self.owner = uuid.uuid4().hex
        self._ui_locks = weakref.WeakKeyDictionary()
        self._dispatch_events = weakref.WeakKeyDictionary()
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS host_jobs (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL UNIQUE, create_key TEXT NOT NULL UNIQUE,
                    request_digest TEXT NOT NULL, config TEXT NOT NULL, paths TEXT NOT NULL,
                    state TEXT NOT NULL, submit_key TEXT UNIQUE, owner TEXT, operation TEXT,
                    receipt_id TEXT, conversation_id TEXT, error_code TEXT,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    cleanup_pending INTEGER NOT NULL DEFAULT 0,
                    artifacts_ready INTEGER NOT NULL DEFAULT 0,
                    dispatch_requested INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS host_slot (
                    task_id TEXT PRIMARY KEY,
                    acquired_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS host_requests (accepted_at REAL NOT NULL, action TEXT NOT NULL);
            ''')
            slot_columns = {row[1] for row in db.execute('PRAGMA table_info(host_slot)')}
            if 'singleton' in slot_columns:
                db.execute('''
                    CREATE TABLE host_slot_v2 (
                        task_id TEXT PRIMARY KEY,
                        acquired_at TEXT NOT NULL
                    )
                ''')
                db.execute('INSERT INTO host_slot_v2(task_id, acquired_at) SELECT task_id, ? FROM host_slot', (now(),))
                db.execute('DROP TABLE host_slot')
                db.execute('ALTER TABLE host_slot_v2 RENAME TO host_slot')
            columns = {row[1] for row in db.execute('PRAGMA table_info(host_jobs)')}
            if 'artifacts_ready' not in columns:
                db.execute('ALTER TABLE host_jobs ADD COLUMN artifacts_ready INTEGER NOT NULL DEFAULT 0')
            if 'dispatch_requested' not in columns:
                db.execute('ALTER TABLE host_jobs ADD COLUMN dispatch_requested INTEGER NOT NULL DEFAULT 0')
            self.migrate_unsent(db)
            self._freeze_legacy_identity(db)
            db.commit()  # Persist schema/legacy phase before opening recovery transaction.
            if recover_on_start:
                db.execute('BEGIN IMMEDIATE')
                # Cancel can precede grant insertion. State alone cannot prove
                # initialization completed; revoke every unfinished creation.
                for row in db.execute("SELECT task_id FROM host_jobs WHERE artifacts_ready=0 OR state='creating'").fetchall():
                    db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (row['task_id'],))
                db.execute("UPDATE host_jobs SET state='creation_failed',owner=NULL,operation=NULL,error_code='creation_interrupted',updated_at=? WHERE state='creating' OR (artifacts_ready=0 AND state='queued')", (now(),))
                placeholders = ','.join('?' for _ in ACTIVE)
                db.execute(f"UPDATE host_jobs SET state='recovery_required',owner=NULL,operation=NULL,error_code='restart_unverified',updated_at=? WHERE state IN ({placeholders})", (now(), *ACTIVE))
        self.initialize_approvals(recover_on_start)
        self._expire()

    @property
    def max_concurrent_tasks(self):
        value = getattr(self.policy, 'max_concurrent_tasks', 3)
        return value if type(value) is int and 1 <= value <= 16 else 3

    def _ui_lock(self):
        loop = asyncio.get_running_loop()
        lock = self._ui_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._ui_locks[loop] = lock
        return lock

    def _dispatch_event(self):
        loop = asyncio.get_running_loop()
        ev = self._dispatch_events.get(loop)
        if ev is None:
            ev = asyncio.Event()
            self._dispatch_events[loop] = ev
        return ev

    def notify_dispatcher(self):
        for ev in list(self._dispatch_events.values()):
            ev.set()

    @staticmethod
    def _row(db, task_id):
        identifier(task_id, 'task_id')
        row = db.execute('SELECT * FROM host_jobs WHERE task_id=?', (task_id,)).fetchone()
        if row is None:
            raise Fault('unknown_host_task', 'host task does not exist')
        return row

    @staticmethod
    def _freeze_legacy_identity(db):
        """Pre-upgrade rows keep their historical 'Neon'/no-effort identity atomically."""
        for row in db.execute('SELECT task_id,config FROM host_jobs').fetchall():
            config = json.loads(row['config'])
            if 'model' in config and 'effort' in config:
                continue
            config.setdefault('model', 'Neon')
            config.setdefault('effort', None)
            db.execute('UPDATE host_jobs SET config=? WHERE task_id=?', (canonical(config), row['task_id']))

    def _task_model(self, config):
        model = config.get('model', 'Neon')
        if model not in self.policy.allowed_models:
            allowed = ', '.join(self.policy.allowed_models)
            raise Fault('policy_denied', f'task model is not allowed by host policy (allowed_models: {allowed})')
        return model

    def _rate(self, db, action):
        clock = time.time()
        db.execute('DELETE FROM host_requests WHERE accepted_at<=?', (clock - 60,))
        if db.execute('SELECT COUNT(*) FROM host_requests').fetchone()[0] >= self.policy.requests_per_minute:
            raise Fault('rate_limited', 'host request rate is exhausted; cancellation and results remain available')
        db.execute('INSERT INTO host_requests(accepted_at,action) VALUES(?,?)', (clock, action))

    def _expire(self):
        """Opportunistic expiry revokes grants; an active native slot is never released."""
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for row in db.execute('SELECT task_id,state,config FROM host_jobs').fetchall():
                if (row['state'] in TERMINAL and row['state'] != 'stopped') or timestamp(json.loads(row['config'])['expires_at']) > timestamp(now()):
                    continue
                db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (row['task_id'],))
                if row['state'] in ('creating', 'queued'):
                    db.execute("UPDATE host_jobs SET state='expired',owner=NULL,operation=NULL,error_code='expired',updated_at=? WHERE task_id=?", (now(), row['task_id']))
                else:
                    db.execute("UPDATE host_jobs SET error_code='expired',updated_at=? WHERE task_id=?", (now(), row['task_id']))

    def _public(self, db, row):
        config = json.loads(row['config'])
        task = db.execute('SELECT revoked FROM tasks WHERE task_id=?', (row['task_id'],)).fetchone()
        slot = db.execute('SELECT 1 FROM host_slot WHERE task_id=?', (row['task_id'],)).fetchone()
        position = None
        if row['state'] == 'queued':
            position = db.execute("SELECT COUNT(*) FROM host_jobs WHERE state='queued' AND sequence<=?", (row['sequence'],)).fetchone()[0]
        # One SQL statement gives the report summary a single read snapshot,
        # including when another process commits an event or acknowledgment.
        latest = db.execute('SELECT e.cursor,e.payload, '
                            '(SELECT COUNT(*) FROM events WHERE task_id=e.task_id) AS event_count, '
                            'EXISTS(SELECT 1 FROM receipts r WHERE r.cursor=e.cursor AND r.task_id=e.task_id) AS received '
                            'FROM events e WHERE e.task_id=? ORDER BY e.cursor DESC LIMIT 1',
                            (row['task_id'],)).fetchone()
        reporting = {'event_count': latest['event_count'] if latest else 0,
                     'latest_cursor': latest['cursor'] if latest else 0,
                     'latest_kind': json.loads(latest['payload'])['kind'] if latest else None,
                     'delivery_status': 'host_received' if latest and latest['received'] else 'pending_pickup' if latest else 'no_report'}
        extra_model_info = {'allowed_models': list(self.policy.allowed_models)}
        if row['prepare_evidence']:
            try:
                prep = json.loads(row['prepare_evidence'])
                if isinstance(prep, dict) and isinstance(prep.get('available_models'), list):
                    extra_model_info['available_models'] = prep['available_models']
            except (TypeError, ValueError):
                pass
        return {**config, 'model': config.get('model', 'Neon'), 'effort': config.get('effort'),
                **extra_model_info,
                'task_id': row['task_id'], 'state': row['state'], 'reporting': reporting,
                'queue_position': position, 'slot_held': slot is not None,
                'revoked': bool(task and task['revoked']),
                'expired': timestamp(config['expires_at']) <= timestamp(now()),
                'cancel_requested': bool(row['cancel_requested']), 'cleanup_pending': bool(row['cleanup_pending']),
                'receipt_id': row['receipt_id'], 'conversation_id': row['conversation_id'],
                'error_code': row['error_code'], 'operation_in_progress': row['operation'] is not None,
                'dispatch_queued': bool(row['dispatch_requested']) and row['state'] == 'queued',
                'automatic_dispatch': False, 'agent_resumed': False,
                'temporary_native_permissions_created': False, 'shared_resources_retained': True,
                'mcp_metrics': self.store.tool_metrics(row['task_id'], db=db),
                'native_approval': self.approval_public(db, row, config), **self.unsent_public(row)}

    def status(self, task_id):
        with self.store.connect() as db:
            return self._public(db, self._row(db, task_id))

    def create(self, request_key, contract, roots, mode, ttl_seconds, origin_id, native_write_rules=[],
               model=None, effort=None):
        reject_secret([request_key, contract, roots, mode, ttl_seconds, origin_id, model, effort])
        identifier(request_key, 'request_key')
        text(contract, 'contract', 128 * 1024)
        try:
            encoded = contract.encode('utf-8')
        except UnicodeError as exc:
            raise Fault('invalid_input', 'contract must be valid UTF-8') from exc
        if not contract.strip() or len(encoded) > 128 * 1024:
            raise Fault('invalid_input', 'contract must contain 1..128 KiB of UTF-8 text')
        # Thinking effort is stricter than model: never silently ignored or downgraded.
        if effort is not None:
            if not isinstance(effort, str) or not effort.strip():
                raise Fault('invalid_input', 'effort must be a non-empty string')
            raise Fault('effort_unsupported', 'thinking effort selection is not supported by the native app')
        selected_model = self.policy.default_model if model is None else model
        if not isinstance(selected_model, str) or selected_model not in self.policy.allowed_models:
            allowed = ', '.join(self.policy.allowed_models)
            raise Fault('invalid_input', f'model is not allowed by host policy (allowed_models: {allowed})')
        rules = validate_rules(self.policy, roots, mode, native_write_rules)
        installation = load_installation_tool(self.store) if rules else None
        if rules and installation is None:
            raise Fault('approval_alias_required', 'native approval tasks require a randomized installation tool')
        digest_inputs = ['v2', contract, roots, mode, ttl_seconds, origin_id, selected_model, effort]
        if rules:
            digest_inputs.extend([rules, installation['canonical_tool'], installation['sha256']])
        digest = hashlib.sha256(canonical(digest_inputs).encode()).hexdigest()
        self._expire()
        # Reserve request identity before grant/file side effects. A retry never repeats them.
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT * FROM host_jobs WHERE create_key=?', (request_key,)).fetchone()
            if existing:
                if existing['request_digest'] == digest:
                    return self._public(db, existing)
                # v0.8.1 rows carry the original five-tuple digest and are frozen
                # to their historical identity: model 'Neon' with no effort.
                legacy_inputs = [contract, roots, mode, ttl_seconds, origin_id]
                if rules:
                    legacy_inputs.extend([rules, installation['canonical_tool'], installation['sha256']])
                legacy_digest = hashlib.sha256(canonical(legacy_inputs).encode()).hexdigest()
                if (existing['request_digest'] == legacy_digest
                        and selected_model == 'Neon' and effort is None):
                    return self._public(db, existing)
                raise Fault('request_conflict', 'request_key already belongs to different task inputs')
            normalized = self.policy.validate_request(roots, mode, ttl_seconds, origin_id)
            integer(ttl_seconds, 'ttl_seconds', 1, 86400)
            pending = db.execute("SELECT COUNT(*) FROM host_jobs WHERE state IN ('creating','queued')").fetchone()[0]
            if pending >= self.policy.max_queue:
                raise Fault('queue_full', 'host pending queue is full')
            self._rate(db, 'create')
            task_id = 'host-' + uuid.uuid4().hex
            directory = Path(self.policy.private_dir) / task_id
            paths = {name: str(directory / filename) for name, filename in (
                ('capability', 'capability.json'), ('contract', 'contract.txt'), ('prompt', 'prompt.txt'),
                ('native_receipt', 'native-receipt.json'))}
            config = {'roots': normalized, 'mode': mode, 'native_write_rules': rules,
                      'model': selected_model, 'effort': effort,
                      'expires_at': (timestamp(now()) + timedelta(seconds=ttl_seconds)).isoformat(),
                      'origin': {'host': self.policy.origin_host, 'id': origin_id},
                      'contract_sha256': hashlib.sha256(encoded).hexdigest()}
            if installation:
                config.update(auto_write_tool=installation['canonical_tool'], installation_config_sha256=installation['sha256'])
            db.execute('INSERT INTO host_jobs(task_id,create_key,request_digest,config,paths,state,owner,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)',
                       (task_id, request_key, digest, canonical(config), canonical(paths), 'creating', self.owner, now(), now()))
            db.execute("UPDATE host_jobs SET send_admitted=0,native_phase='creating' WHERE task_id=?", (task_id,))
        try:
            directory.mkdir(mode=0o700)
            self.store.grant(task_id, normalized, mode, config['expires_at'], self.policy.origin_host, origin_id, paths['capability'])
            contract_file = CredentialFile(paths['contract'])
            try:
                contract_file.write_text(contract)
            finally:
                contract_file.close()
            prompt = prepare_prompt(self.store, paths['capability'], paths['contract'], paths['prompt'],
                                    write_tool=installation['canonical_tool'] if installation else None)
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                if row['state'] != 'creating' or row['owner'] != self.owner:
                    raise Fault('creation_interrupted', 'task creation ownership changed')
                config['prompt_sha256'] = prompt['sha256']
                db.execute("UPDATE host_jobs SET state='queued',native_phase='queued',owner=NULL,artifacts_ready=1,config=?,updated_at=? WHERE task_id=?", (canonical(config), now(), task_id))
        except Exception:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
                db.execute("UPDATE host_jobs SET state='creation_failed',owner=NULL,operation=NULL,error_code='creation_failed',updated_at=? WHERE task_id=? AND state='creating'", (now(), task_id))
        return self.status(task_id)

    @staticmethod
    def _evidence(value):
        if not isinstance(value, dict):
            return {'submitted': None, 'error_code': 'invalid_helper_result'}
        result = {key: value.get(key) for key in ('preparation_verified', 'submitted', 'running_verified', 'stop_verified',
                                                 'receipt_id', 'conversation_id', 'error_code', 'phase', 'native_phase', 'helper_stage',
                                                 'preparation_no_effect', 'ui_mutation_possible', 'unsent_verified', 'send_attempted',
                                                 'state', 'unsent_context_verified', 'unsent_draft_present', 'cleanup_verified',
                                                 'task_id', 'prompt_sha256', 'prompt_length', 'running', 'pid', 'version', 'observation_basis')}
        try:
            reject_secret(result)
            for key in ('preparation_verified', 'submitted', 'running_verified', 'stop_verified', 'preparation_no_effect',
                        'ui_mutation_possible', 'unsent_verified', 'send_attempted', 'unsent_context_verified',
                        'unsent_draft_present', 'cleanup_verified', 'running'):
                if result[key] is not None and type(result[key]) is not bool:
                    raise ValueError
            if result.get('stop_verified') is True and result.get('running_verified') is True:
                raise ValueError
            if result.get('submitted') is False and result.get('running_verified') is True:
                raise ValueError
            for key in ('error_code', 'phase', 'native_phase', 'helper_stage'):
                if result[key] is not None and (not isinstance(result[key], str) or re.fullmatch('[a-z][a-z0-9_]{0,63}', result[key]) is None):
                    raise ValueError
            for key in ('receipt_id', 'conversation_id', 'error_code', 'phase', 'native_phase', 'helper_stage',
                        'state', 'task_id', 'prompt_sha256', 'version', 'observation_basis'):
                if result[key] is not None:
                    text(result[key], key, 512)
            if 'available_models' in value and value['available_models'] is not None:
                avail = value['available_models']
                if not isinstance(avail, list) or any(not isinstance(m, str) or m not in ALLOWED_MODELS for m in avail):
                    raise ValueError
                result['available_models'] = list(dict.fromkeys(avail))
        except (Fault, ValueError):
            return {'submitted': None, 'error_code': 'invalid_helper_result'}
        return result

    async def _call(self, method, *arguments, **keywords):
        try:
            return self._evidence(await asyncio.wait_for(getattr(self.helper, method)(*arguments, **keywords), self.policy.helper_timeout_seconds))
        except asyncio.TimeoutError:
            return {'submitted': None, 'error_code': 'helper_timeout'}
        except Exception:
            return {'submitted': None, 'error_code': 'helper_error'}

    @staticmethod
    def _matches(row, evidence):
        return bool(row['receipt_id'] and evidence.get('receipt_id') == row['receipt_id']
                    and (not row['conversation_id'] or evidence.get('conversation_id') == row['conversation_id']))

    def _finish(self, db, task_id, state, error=None):
        if state != 'stopped':
            db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
        # This controller never creates per-task native folder permissions. A
        # verified stop clears pending activity while shared connections remain.
        db.execute('UPDATE host_jobs SET state=?,owner=NULL,operation=NULL,cleanup_pending=0,dispatch_requested=0,error_code=?,updated_at=? WHERE task_id=?', (state, error, now(), task_id))
        db.execute('DELETE FROM host_slot WHERE task_id=?', (task_id,))

    def _abandoned(self, task_id, operation):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if operation in ('prepare', 'send'):
                self.remember_failure(db, task_id, operation + '_cancelled', operation)
            db.execute("UPDATE host_jobs SET state=?,owner=NULL,operation=NULL,error_code=?,updated_at=? WHERE task_id=? AND owner=?",
                       ('submission_unknown' if operation == 'send' else 'recovery_required', operation + '_cancelled', now(), task_id, self.owner))

    async def submit(self, task_id, request_key, async_dispatch=False):
        reject_secret([task_id, request_key])
        identifier(request_key, 'request_key')
        if type(async_dispatch) is not bool:
            raise Fault('invalid_input', 'async_dispatch must be a boolean')
        self._expire()
        if async_dispatch:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                used = db.execute('SELECT task_id FROM host_jobs WHERE submit_key=?', (request_key,)).fetchone()
                if used and used['task_id'] != task_id:
                    raise Fault('request_conflict', 'submission key belongs to another task')
                if row['submit_key']:
                    if row['submit_key'] != request_key:
                        raise Fault('already_submitted', 'this task already has a submission attempt; reconcile instead')
                    return self._public(db, row)
                if row['state'] != 'queued':
                    raise Fault('invalid_state', 'only a queued task can be submitted')
                self._task_model(json.loads(row['config']))
                self.store.task(task_id)
                self.policy.validate_request(json.loads(row['config'])['roots'], json.loads(row['config'])['mode'],
                                             1, json.loads(row['config'])['origin']['id'])
                db.execute('UPDATE host_jobs SET dispatch_requested=1,submit_key=?,updated_at=? WHERE task_id=?',
                           (request_key, now(), task_id))
                out = self._public(db, self._row(db, task_id))
            self.notify_dispatcher()
            return out
        # Fast-path idempotency and capacity checks avoid blocking behind an
        # in-progress native UI submission for duplicate retries or a full pool.
        with self.store.connect() as db:
            row = self._row(db, task_id)
            used = db.execute('SELECT task_id FROM host_jobs WHERE submit_key=?', (request_key,)).fetchone()
            if used and used['task_id'] != task_id:
                raise Fault('request_conflict', 'submission key belongs to another task')
            if row['submit_key']:
                if row['submit_key'] != request_key:
                    raise Fault('already_submitted', 'this task already has a submission attempt; reconcile instead')
                return self._public(db, row)
            if row['state'] != 'queued':
                raise Fault('invalid_state', 'only a queued task can be submitted')
            self._task_model(json.loads(row['config']))
            active_slots = db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0]
            limit = self.max_concurrent_tasks
            if active_slots >= limit:
                raise Fault('native_busy', f'native execution slots are full ({active_slots}/{limit} active)')
        return await self._submit_locked(task_id, request_key, from_dispatcher=False)

    async def _submit_locked(self, task_id, request_key, *, from_dispatcher=False):
        requeued = False
        async with self._ui_lock():
            self._expire()
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                if not from_dispatcher:
                    used = db.execute('SELECT task_id FROM host_jobs WHERE submit_key=?', (request_key,)).fetchone()
                    if used and used['task_id'] != task_id:
                        raise Fault('request_conflict', 'submission key belongs to another task')
                    if row['submit_key']:
                        if row['submit_key'] != request_key:
                            raise Fault('already_submitted', 'this task already has a submission attempt; reconcile instead')
                        return self._public(db, row)
                if row['state'] != 'queued':
                    if from_dispatcher:
                        return self._public(db, row)
                    raise Fault('invalid_state', 'only a queued task can be submitted')
                task_model = self._task_model(json.loads(row['config']))
                self.store.task(task_id)
                self.policy.validate_request(json.loads(row['config'])['roots'], json.loads(row['config'])['mode'],
                                             1, json.loads(row['config'])['origin']['id'])
                if from_dispatcher:
                    first = db.execute("SELECT task_id FROM host_jobs WHERE state='queued' AND dispatch_requested=1 ORDER BY sequence LIMIT 1").fetchone()
                    if not first or first['task_id'] != task_id:
                        return self._public(db, row)
                else:
                    first = db.execute("SELECT task_id FROM host_jobs WHERE state IN ('creating','queued') ORDER BY sequence LIMIT 1").fetchone()
                    if first['task_id'] != task_id:
                        raise Fault('queue_order', 'an earlier queued task must be admitted first')
                active_slots = db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0]
                limit = self.max_concurrent_tasks
                if active_slots >= limit:
                    if from_dispatcher:
                        return self._public(db, row)
                    raise Fault('native_busy', f'native execution slots are full ({active_slots}/{limit} active)')
                self._rate(db, 'submit')
                db.execute('INSERT INTO host_slot(task_id,acquired_at) VALUES(?,?)', (task_id, now()))
                db.execute("UPDATE host_jobs SET state='preparing',native_phase='preparing',send_admitted=0,submit_key=?,owner=?,operation='prepare',cleanup_pending=1,updated_at=? WHERE task_id=?",
                           (request_key, self.owner, now(), task_id))
                paths = json.loads(row['paths'])
            try:
                prepared = await self._call('prepare', paths['prompt'], paths['native_receipt'], model=task_model)
            except asyncio.CancelledError:
                self._abandoned(task_id, 'prepare')
                raise
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                if row['owner'] != self.owner or row['operation'] != 'prepare':
                    return self._public(db, row)
                if (prepared.get('preparation_verified') is not True or not prepared.get('receipt_id')
                        or prepared.get('submitted') is not False):
                    error = prepared.get('error_code') or 'preparation_unverified'
                    phase = prepared.get('native_phase') or 'prepare_unknown'
                    if (from_dispatcher and error == 'user_active' and not row['cancel_requested']
                            and self.no_effect(prepared) and self.no_effect_consistent(db, row, paths)):
                        db.execute('DELETE FROM host_slot WHERE task_id=?', (task_id,))
                        db.execute("UPDATE host_jobs SET state='queued',native_phase=NULL,owner=NULL,operation=NULL,cleanup_pending=0,error_code=NULL,updated_at=? WHERE task_id=?",
                                   (now(), task_id))
                        requeued = True
                    else:
                        self.remember_failure(db, task_id, error, phase)
                        db.execute('UPDATE host_jobs SET prepare_evidence=?,native_phase=? WHERE task_id=?',
                                   (canonical(prepared), phase, task_id))
                        if self.no_effect(prepared) and self.no_effect_consistent(db, row, paths):
                            self._finish(db, task_id, 'cancelled' if row['cancel_requested'] else 'failed', error)
                            db.execute("UPDATE host_jobs SET recovery_basis='typed_prepare_no_effect' WHERE task_id=?", (task_id,))
                        else:
                            if self.no_effect(prepared):
                                error = 'preparation_evidence_conflict'
                            db.execute("UPDATE host_jobs SET state='recovery_required',owner=NULL,operation=NULL,receipt_id=?,conversation_id=?,error_code=?,updated_at=? WHERE task_id=?",
                                       (prepared.get('receipt_id'), prepared.get('conversation_id'), error, now(), task_id))
                        return self._public(db, self._row(db, task_id))
                if not requeued:
                    db.execute("UPDATE host_jobs SET state='prepared',native_phase='prepared',prepare_evidence=?,receipt_id=?,conversation_id=?,operation=NULL,updated_at=? WHERE task_id=?",
                               (canonical(prepared), prepared['receipt_id'], prepared.get('conversation_id'), now(), task_id))
            if requeued:
                return {**self.status(task_id), 'requeued_user_active': True}
            # Recheck expiry/revocation after preparation and immediately before sender admission.
            self._expire()
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                if row['owner'] != self.owner or row['state'] != 'prepared':
                    return self._public(db, row)
                try:
                    self.store.task(task_id)
                except Fault:
                    self.remember_failure(db, task_id, 'authorization_ended_before_send', 'prepared')
                    db.execute("UPDATE host_jobs SET state='recovery_required',native_phase='prepared_unsent',owner=NULL,operation=NULL,error_code='authorization_ended_before_send',updated_at=? WHERE task_id=?", (now(), task_id))
                    return self._public(db, self._row(db, task_id))
                if row['cancel_requested']:
                    self.remember_failure(db, task_id, 'cancelled_before_send', 'prepared')
                    db.execute("UPDATE host_jobs SET state='recovery_required',native_phase='prepared_unsent',owner=NULL,operation=NULL,error_code='cancelled_before_send',updated_at=? WHERE task_id=?", (now(), task_id))
                    return self._public(db, self._row(db, task_id))
                db.execute("UPDATE host_jobs SET state='sending',native_phase='send_admitted',send_admitted=1,dispatch_requested=0,operation='send',updated_at=? WHERE task_id=?", (now(), task_id))
            try:
                sent = await self._call('send', paths['prompt'], paths['native_receipt'], model=task_model)
            except asyncio.CancelledError:
                self._abandoned(task_id, 'send')
                raise
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                if row['owner'] != self.owner or row['operation'] != 'send':
                    return self._public(db, row)
                matches = self._matches(row, sent)
                if sent.get('submitted') is False and matches:
                    error = sent.get('error_code') or 'not_submitted'
                    self.remember_failure(db, task_id, error, 'send_admitted')
                    db.execute("UPDATE host_jobs SET state='recovery_required',owner=NULL,operation=NULL,error_code=?,updated_at=? WHERE task_id=?", (error, now(), task_id))
                else:
                    running = sent.get('submitted') is True and sent.get('running_verified') is True and matches
                    if not running:
                        self.remember_failure(db, task_id, sent.get('error_code') or 'submission_unverified', 'send_admitted')
                    db.execute('UPDATE host_jobs SET state=?,owner=NULL,operation=NULL,conversation_id=COALESCE(conversation_id,?),error_code=?,updated_at=? WHERE task_id=?',
                               ('running' if running else 'submission_unknown', sent.get('conversation_id') if matches else None,
                                None if running else sent.get('error_code') or 'submission_unverified', now(), task_id))
                cancelled = bool(row['cancel_requested'])
        if cancelled:
            return await self.cancel(task_id)
        return self.status(task_id)

    async def _dispatch_next_queued(self):
        self._expire()
        with self.store.connect() as db:
            active_slots = db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0]
            if active_slots >= self.max_concurrent_tasks:
                return 'idle'
            head = db.execute("SELECT task_id,submit_key FROM host_jobs WHERE state='queued' AND dispatch_requested=1 ORDER BY sequence LIMIT 1").fetchone()
            if not head:
                return 'idle'
            task_id, req_key = head['task_id'], head['submit_key']
        try:
            res = await self._submit_locked(task_id, req_key, from_dispatcher=True)
        except Fault:
            return 'backoff'
        if res.get('requeued_user_active'):
            return 'backoff'
        return 'dispatched'

    async def run_dispatcher(self, stop_event):
        ev = self._dispatch_event()
        while not stop_event.is_set():
            ev.clear()
            try:
                outcome = await self._dispatch_next_queued()
            except asyncio.CancelledError:
                raise
            except Exception:
                outcome = 'backoff'
            if outcome == 'dispatched':
                continue
            wait_for = 2.0 if outcome == 'backoff' else 1.0
            stop_task = asyncio.create_task(stop_event.wait())
            ev_task = asyncio.create_task(ev.wait())
            try:
                done, pending = await asyncio.wait(
                    {stop_task, ev_task}, timeout=wait_for, return_when=asyncio.FIRST_COMPLETED,
                )
                for t in pending:
                    t.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
            except asyncio.CancelledError:
                stop_task.cancel()
                ev_task.cancel()
                raise

    def read(self, task_id, root, path, start_line=1, end_line=None):
        self.status(task_id)  # A legacy or independently granted task is not a host job.
        task = self.store.task(task_id)
        registered = {name: record['path'] for name, record in task['roots'].items()}
        self.policy.validate_request(registered, task['mode'], 1, task['origin']['id'])
        return Workspace(self.store, task_id).read(root, path, start_line, end_line)

    def result(self, task_id, after=0, limit=50):
        state = self.status(task_id)
        return {**state, **self.store.events(task_id, after, limit)}

    async def wait(self, task_id, after=0, timeout_seconds=30):
        self.status(task_id)
        events = await self.store.wait(task_id, after, timeout_seconds)
        return {**self.status(task_id), **events}

    def accept(self, task_id, cursor, receipt, revoke=True):
        self.status(task_id)
        integer(cursor, 'cursor', 1, 2**63 - 1)
        if type(revoke) is not bool:
            raise Fault('invalid_input', 'revoke must be a boolean')
        reject_secret(receipt)
        if not isinstance(receipt, (str, dict)) or not receipt:
            raise Fault('invalid_receipt', 'receipt must be nonempty text or an object')
        content = canonical({'task_id': task_id, 'event_cursor': cursor, 'receipt': receipt}) + '\n'
        if len(content.encode()) > 128 * 1024:
            raise Fault('invalid_receipt', 'receipt exceeds 128 KiB')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = self._row(db, task_id)
            path = Path(json.loads(row['paths'])['contract']).parent / f'accept-{cursor}.json'
            if path.exists() or path.is_symlink():
                if read_text_file(path, 128 * 1024, private=True) != content:
                    raise Fault('receipt_conflict', 'this event already has different receipt material')
            else:
                output = CredentialFile(path)
                try:
                    output.write_text(content)
                finally:
                    output.close()
        accepted = self.store.ack(task_id, cursor, str(path), hashlib.sha256(content.encode()).hexdigest(), revoke=revoke)
        if revoke:
            self.invalidate_approvals(task_id)
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                event_row = db.execute('SELECT payload FROM events WHERE task_id=? AND cursor=?', (task_id, cursor)).fetchone()
                kind = json.loads(event_row['payload']).get('kind') if event_row else None
                if kind in ('completed', 'blocked', 'failed'):
                    row = self._row(db, task_id)
                    slot = db.execute('SELECT 1 FROM host_slot WHERE task_id=?', (task_id,)).fetchone()
                    if slot is not None or row['state'] in ACTIVE or row['cleanup_pending']:
                        if row['state'] not in TERMINAL:
                            self._finish(db, task_id, 'stopped')
                        else:
                            db.execute('DELETE FROM host_slot WHERE task_id=?', (task_id,))
                            db.execute('UPDATE host_jobs SET cleanup_pending=0,updated_at=? WHERE task_id=?', (now(), task_id))
            self.notify_dispatcher()
        return {**self.status(task_id), 'host_received': accepted['host_received'],
                'delivery_status': accepted['delivery_status'], 'delivery_accepted': accepted['delivery_accepted'],
                'accepted_cursor': cursor, 'receipt_sha256': accepted['receipt']['sha256']}

    async def _observe(self, task_id, action):
        with self.store.connect() as db:
            row = self._row(db, task_id)
            slot = db.execute('SELECT task_id FROM host_slot WHERE task_id=?', (task_id,)).fetchone()
            if not slot or row['operation'] is not None:
                return self._public(db, row)
        async with self._ui_lock():
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                slot = db.execute('SELECT task_id FROM host_slot WHERE task_id=?', (task_id,)).fetchone()
                if not slot or row['operation'] is not None:
                    return self._public(db, row)
                db.execute('UPDATE host_jobs SET operation=?,owner=?,updated_at=? WHERE task_id=?', (action, self.owner, now(), task_id))
                paths = json.loads(row['paths'])
                task_model = json.loads(row['config']).get('model', 'Neon')
            try:
                import inspect
                extra = {}
                if action == 'status':
                    extra['prompt_file'] = paths['prompt']
                elif action == 'stop' and 'prompt_file' in inspect.signature(getattr(self.helper, 'stop')).parameters:
                    extra['prompt_file'] = paths['prompt']
                evidence = await self._call(action, paths['native_receipt'], model=task_model, **extra)
            except asyncio.CancelledError:
                self._abandoned(task_id, action)
                raise
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                if row['owner'] != self.owner or row['operation'] != action:
                    return self._public(db, row)
                matches = self._matches(row, evidence)
                if matches and evidence.get('stop_verified') is True:
                    self._finish(db, task_id, 'cancelled' if row['cancel_requested'] else 'stopped')
                else:
                    running = matches and evidence.get('running_verified') is True
                    db.execute('UPDATE host_jobs SET state=?,owner=NULL,operation=NULL,error_code=?,updated_at=? WHERE task_id=?',
                               ('running' if running else 'recovery_required', evidence.get('error_code') or (None if running else 'stop_unverified'), now(), task_id))
                return self._public(db, self._row(db, task_id))

    async def cancel(self, task_id):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = self._row(db, task_id)
            db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
            db.execute('UPDATE host_jobs SET cancel_requested=1,updated_at=? WHERE task_id=?', (now(), task_id))
            if row['state'] in ('creating', 'queued'):
                self._finish(db, task_id, 'cancelled')
            row = self._row(db, task_id)
            in_progress = row['state'] in TERMINAL or row['operation'] is not None
        self.invalidate_approvals(task_id)
        if in_progress:
            return self.status(task_id)
        row = self.status(task_id)
        if row['send_admitted'] is False or (row['send_admitted'] is None and row['receipt_id'] is None):
            return await self.observe_unsent(task_id)
        return await self._observe(task_id, 'stop')

    async def reconcile(self, task_id, wait_seconds=0):
        import math, random
        if (isinstance(wait_seconds, bool) or not isinstance(wait_seconds, (int, float))
                or not math.isfinite(wait_seconds) or not 0 <= wait_seconds <= 20):
            raise Fault('invalid_input', 'wait_seconds must be between 0 and 20')
        deadline = time.monotonic() + float(wait_seconds)
        attempt = 0
        while True:
            self._expire()
            row = self.status(task_id)
            if row['send_admitted'] is False or (row['send_admitted'] is None and row['receipt_id'] is None):
                result = await self.observe_unsent(task_id)
            else:
                result = await self._observe(task_id, 'status')
            if wait_seconds == 0 or (result['state'] in TERMINAL and not result['slot_held']):
                return result
            if result.get('operation_in_progress'):
                return result
            if result.get('error_code') not in (None, 'observation_unverified', 'stop_unverified', 'helper_timeout', 'helper_error'):
                return result
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return result
            upper = min(4.0, 0.5 * (2 ** attempt))
            delay = min(remaining, random.uniform(min(0.25, upper), upper))
            attempt += 1
            await asyncio.sleep(delay)

    def apply(self, task_id):
        """Commit staged files for an active read_write task with preflight, rule, CAS, and idempotent retry."""
        self._expire()
        with self.store.connect() as db:
            row = self._row(db, task_id)
            config = json.loads(row['config'])
            if row['cancel_requested']:
                raise Fault('cancelled', 'cannot apply staged files for a cancelled task')
            task = self.store.task(task_id, active=True)
            if task['mode'] != 'read_write':
                raise Fault('read_only', 'cannot apply staged files for a read_only task')
            self.policy.validate_request(config['roots'], task['mode'], 1, config['origin']['id'])
            rules = config.get('native_write_rules') or []
            if rules:
                validate_rules(self.policy, config['roots'], task['mode'], rules)
        staged = self.store.staged_files(task_id)
        if not staged:
            return {'task_id': task_id, 'applied': [], 'count': 0}
        ws = Workspace(self.store, task_id)
        plan = []
        # Pre-check every staged entry (digest integrity, rules, and preflight/idempotent create) before any write.
        for item in staged:
            actual_bytes = item['content'].encode('utf-8')
            actual_sha = hashlib.sha256(actual_bytes).hexdigest()
            if actual_sha != item['content_sha256']:
                raise Fault('staged_integrity_failed', 'staged file digest does not match content')
            op = 'create' if item['expected_sha256'] is None else 'update'
            if rules:
                candidate = {'root': item['root'], 'path': item['path'],
                             'operation': op, 'expected_sha256': item['expected_sha256']}
                if candidate not in rules:
                    raise Fault('approval_target_denied', 'staged file is outside task native_write_rules')
            already_committed = False
            try:
                ws.preflight_write(item['root'], item['path'], item['content'], item['expected_sha256'])
            except Fault as exc:
                if exc.code == 'write_conflict' and op == 'create':
                    existing = ws.read(item['root'], item['path'])
                    if existing.get('sha256') == actual_sha:
                        already_committed = True
                    else:
                        raise
                else:
                    raise
            plan.append((item, op, actual_sha, len(actual_bytes), already_committed))
        applied = []
        for item, op, actual_sha, byte_len, already_committed in plan:
            if not already_committed:
                written = ws.write(item['root'], item['path'], item['content'], item['expected_sha256'])
                final_sha = written.get('after_sha256') or written.get('sha256') or actual_sha
            else:
                final_sha = actual_sha
            # Conditional delete: never remove a newer concurrent stage_file update.
            self.store.delete_staged_file(
                task_id, item['root'], item['path'],
                content_sha256=item['content_sha256'], updated_at=item['updated_at'],
            )
            applied.append({
                'root': item['root'],
                'path': item['path'],
                'operation': op,
                'sha256': final_sha,
                'bytes': byte_len,
            })
        return {'task_id': task_id, 'applied': applied, 'count': len(applied)}

    async def run_task(self, request_key, contract, roots, mode, ttl_seconds, origin_id,
                       native_write_rules=(), wait_seconds=30, auto_accept=False, model=None, effort=None):
        """Deterministic composite entry: create -> submit -> wait/advance -> optional apply + auto-accept."""
        import math
        if (isinstance(wait_seconds, bool) or not isinstance(wait_seconds, (int, float))
                or not math.isfinite(wait_seconds) or not 0 <= wait_seconds <= 30):
            raise Fault('invalid_input', 'wait_seconds must be between 0 and 30')
        created = self.create(request_key, contract, roots, mode, ttl_seconds, origin_id, list(native_write_rules),
                              model=model, effort=effort)
        task_id = created['task_id']
        submitted = await self.submit(task_id, f'{request_key}:submit')
        if submitted['state'] not in ('running',):
            return submitted
        if wait_seconds == 0:
            return submitted
        deadline = time.monotonic() + float(wait_seconds)
        if native_write_rules:
            result = await self.advance(task_id, after=0, timeout_seconds=wait_seconds)
            if not (result.get('events') or []) and (result.get('native_approval') or {}).get('status') == 'blocked':
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    result = await self.wait(task_id, after=0, timeout_seconds=remaining)
        else:
            result = await self.wait(task_id, after=0, timeout_seconds=wait_seconds)
        events = result.get('events') or []
        if auto_accept and events:
            latest = events[-1]
            if latest.get('kind') == 'completed':
                applied = None
                if mode == 'read_write' and self.store.staged_files(task_id):
                    applied = self.apply(task_id)
                accepted = self.accept(
                    task_id,
                    latest['cursor'],
                    {'accepted_by': 'host_task_run', 'kind': 'completed', 'cursor': latest['cursor']},
                    revoke=True,
                )
                out = {**accepted, 'events': events, 'next_cursor': result.get('next_cursor', latest['cursor'])}
                if applied is not None:
                    out['applied'] = applied['applied']
                return out
        return result
