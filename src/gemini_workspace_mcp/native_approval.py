"""Bounded host-only native approval. Snapshots stay private; writes remain worker operations."""
import asyncio
import hashlib
import hmac
import json
import math
import re
import time
import uuid
from pathlib import Path

from .approval_policy import validate_rules
from .capabilities import AuthorizedStore, CredentialFile, reject_secret
from .policy import Fault, integer, now, timestamp
from .prompts import read_text_file
from .store import canonical
from .workspace import Workspace
from .installation_tool import load_installation_tool
from .installation_identity import load_attestation

HASH = re.compile(r'[0-9a-f]{64}')
SNAPSHOT_FIELDS = {'version', 'state', 'identity_verified', 'receipt_id', 'prompt_sha256',
                   'message_binding', 'server_observed', 'provenance_basis', 'canonical_tool', 'observed_label',
                   'attestation_sha256', 'card_sha256', 'raw_details'}
DETAILS = re.compile(r'\ACapability: ([^\r\n]+)\nContent: ([\s\S]*)\nExpected Sha256: (<null>|[0-9a-f]{64})\nPath: ([^\r\n]+)\nRoot: ([^\r\n]+)\nTask Id: ([^\r\n]+)\n?\Z')
LABEL = re.compile(r'(?:\A|\n)(?:Capability|Content|Expected Sha256|Path|Root|Task Id):')


def strict_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError('duplicate key')
            value[key] = item
        return value
    def constant(_):
        raise ValueError('invalid JSON constant')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def parse_details(raw):
    """Parse the observed renderer's full details only; ambiguous labels fail closed."""
    if not isinstance(raw, str) or len(raw.encode('utf-8')) > 2 * 1024 * 1024:
        raise Fault('approval_details_invalid', 'native tool details are invalid or oversized')
    match = DETAILS.fullmatch(raw)
    if not match or LABEL.search(match[2]):
        raise Fault('approval_details_invalid', 'native tool details are incomplete or ambiguous')
    cap, content, expected, path, root, task_id = match.groups()
    result = dict(task_id=task_id, capability=cap, root=root, path=path, content=content,
                  expected_sha256=None if expected == '<null>' else expected)
    reject_secret({k: v for k, v in result.items() if k != 'capability'})
    return result


class NativeApprovalMixin:
    def initialize_approvals(self, recover_on_start):
        pending = []
        with self.store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS host_approval_state (
                    task_id TEXT PRIMARY KEY, status TEXT NOT NULL, reason TEXT, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS host_approval_attempts (
                    approval_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, rule_key TEXT NOT NULL,
                    card_sha256 TEXT NOT NULL, snapshot_sha256 TEXT NOT NULL,
                    authorization_file TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL,
                    UNIQUE(task_id,rule_key), UNIQUE(task_id,card_sha256)
                );
            ''')
            if recover_on_start:
                pending = db.execute("SELECT * FROM host_approval_attempts WHERE state='reserved'").fetchall()
                for attempt in pending:
                    db.execute("UPDATE host_approval_attempts SET state='unknown' WHERE approval_id=?", (attempt['approval_id'],))
                    self._approval_state(db, attempt['task_id'], 'unknown', 'approval_interrupted')
        for attempt in pending:
            self._remove_authorization(attempt['authorization_file'])

    @staticmethod
    def _approval_state(db, task_id, status, reason=None):
        db.execute('INSERT INTO host_approval_state(task_id,status,reason,updated_at) VALUES(?,?,?,?) '
                   'ON CONFLICT(task_id) DO UPDATE SET status=excluded.status,reason=excluded.reason,updated_at=excluded.updated_at',
                   (task_id, status, reason, now()))

    def approval_public(self, db, row, config):
        state = db.execute('SELECT status,reason FROM host_approval_state WHERE task_id=?', (row['task_id'],)).fetchone()
        attempts = db.execute('SELECT COUNT(*) FROM host_approval_attempts WHERE task_id=?', (row['task_id'],)).fetchone()[0]
        return {'status': state['status'] if state else ('waiting' if config.get('native_write_rules') else 'disabled'),
                'reason': state['reason'] if state else None, 'attempt_count': attempts}

    def _remove_authorization(self, value):
        # Only paths allocated under the immutable private installation directory.
        path = Path(value)
        private = Path(self.policy.private_dir).resolve()
        try:
            if private not in path.parent.resolve(strict=True).parents:
                return False
            path.unlink(missing_ok=True)
            return True
        except OSError:
            return False

    def invalidate_approvals(self, task_id):
        with self.store.connect() as db:
            rows = db.execute('SELECT authorization_file FROM host_approval_attempts WHERE task_id=?', (task_id,)).fetchall()
        for row in rows:
            if not self._remove_authorization(row['authorization_file']):
                with self.store.connect() as db:
                    self._approval_state(db, task_id, 'unknown', 'authorization_cleanup_failed')

    def _approval_active(self, db, task_id, *, owned=False):
        row = self._row(db, task_id)
        config = json.loads(row['config'])
        slot = db.execute('SELECT task_id FROM host_slot WHERE task_id=?', (task_id,)).fetchone()
        if not config.get('native_write_rules') or getattr(self.policy, 'allow_native_write_approval', False) is not True:
            raise Fault('approval_disabled', 'native write approval is not enabled for this task')
        if not slot or row['state'] not in ('running', 'recovery_required', 'submission_unknown'):
            raise Fault('approval_wrong_activity', 'native activity does not belong to this task')
        if row['cancel_requested']:
            raise Fault('approval_cancelled', 'task cancellation has been requested')
        if owned and (row['operation'] != 'advance' or row['owner'] != self.owner):
            raise Fault('approval_ownership_changed', 'native approval ownership changed')
        if not owned and row['operation'] is not None:
            raise Fault('approval_busy', 'another native operation is in progress')
        installation = load_installation_tool(self.store)
        if (installation is None or config.get('auto_write_tool') != installation['canonical_tool']
                or config.get('installation_config_sha256') != installation['sha256']):
            raise Fault('approval_alias_changed', 'task randomized installation tool is missing or changed')
        task = self.store.task(task_id)
        if task['mode'] != 'read_write':
            raise Fault('read_only', 'this task cannot approve writes')
        self.policy.validate_request(config['roots'], task['mode'], 1, config['origin']['id'])
        validate_rules(self.policy, config['roots'], task['mode'], config['native_write_rules'])
        return row, config

    def _approval_identity(self, paths, *, required=True, deadline=None):
        attestation = load_attestation(self.policy, self.store, deadline=deadline)
        if attestation is None:
            if required:
                raise Fault('approval_attestation_required', 'a verified installation attestation is required')
            return None
        try:
            receipt = strict_json(read_text_file(paths['native_receipt'], 131072, private=True))
            if ((attestation['app_pid'] is not None and receipt['pid'] != attestation['app_pid'])
                    or receipt['version'] != attestation['app_version']):
                raise ValueError()
        except (KeyError, TypeError, ValueError):
            raise Fault('approval_attestation_mismatch', 'installation attestation does not match the task receipt') from None
        return attestation

    def _check_snapshot(self, row, config, paths, output_file, evidence, *, deadline=None):
        attestation = self._approval_identity(paths, deadline=deadline)
        raw = read_text_file(output_file, 8 * 1024 * 1024, private=True)
        snapshot_hash = hashlib.sha256(raw.encode('utf-8')).hexdigest()
        if snapshot_hash != evidence.get('snapshot_sha256'):
            raise Fault('approval_snapshot_mismatch', 'approval snapshot digest does not match')
        try:
            snapshot = strict_json(raw)
        except (ValueError, TypeError):
            raise Fault('approval_snapshot_invalid', 'approval snapshot JSON is invalid') from None
        if (not isinstance(snapshot, dict) or set(snapshot) != SNAPSHOT_FIELDS or type(snapshot['version']) is not int
                or snapshot['version'] != 2 or snapshot['state'] != 'pending' or snapshot['identity_verified'] is not True
                or snapshot['message_binding'] != 'latest_unique_user_message'
                or snapshot['receipt_id'] != row['receipt_id'] or snapshot['prompt_sha256'] != config['prompt_sha256']
                or snapshot['canonical_tool'] != config['auto_write_tool']
                or snapshot['canonical_tool'] != attestation['canonical_tool']
                or snapshot['observed_label'] != attestation['observed_label']
                or snapshot['server_observed'] is not False
                or snapshot['provenance_basis'] != 'randomized_installation_tool'
                or snapshot['attestation_sha256'] != attestation['_sha256']
                or evidence.get('attestation_sha256') != attestation['_sha256']
                or not isinstance(snapshot['card_sha256'], str)
                or not HASH.fullmatch(snapshot['card_sha256']) or snapshot['card_sha256'] != evidence.get('card_sha256')):
            raise Fault('approval_snapshot_invalid', 'approval snapshot binding is invalid')
        arguments = parse_details(snapshot['raw_details'])
        if arguments['task_id'] != row['task_id']:
            raise Fault('approval_task_mismatch', 'native tool belongs to another task')
        try:
            credential = strict_json(read_text_file(paths['capability'], 16384, private=True))
            if credential['task_id'] != row['task_id'] or not hmac.compare_digest(credential['capability'], arguments['capability']):
                raise ValueError()
        except (TypeError, KeyError, ValueError):
            raise Fault('unauthorized', 'native tool capability does not match this task') from None
        scoped = AuthorizedStore(self.store, row['task_id'], arguments['capability'])
        operation = 'create' if arguments['expected_sha256'] is None else 'update'
        rule = {'root': arguments['root'], 'path': arguments['path'], 'operation': operation,
                'expected_sha256': arguments['expected_sha256']}
        if rule not in config['native_write_rules']:
            raise Fault('approval_target_denied', 'native write is outside the explicit task rules')
        checked = Workspace(scoped, row['task_id']).preflight_write(arguments['root'], arguments['path'],
                       arguments['content'], arguments['expected_sha256'])
        if checked['operation'] != operation:
            raise Fault('approval_target_denied', 'native write operation does not match the rule')
        return snapshot['card_sha256'], snapshot_hash, hashlib.sha256(canonical(rule).encode()).hexdigest()

    async def _approval_call(self, method, *args, deadline, model, **kwargs):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError()
        value = await asyncio.wait_for(getattr(self.helper, method)(*args, model=model, **kwargs), remaining)
        if not isinstance(value, dict):
            raise Fault('approval_helper_invalid', 'native approval helper returned invalid metadata')
        keys = {'state', 'identity_verified', 'receipt_id', 'prompt_sha256', 'card_sha256',
                'snapshot_sha256', 'attestation_sha256', 'approval_id', 'action_attempted', 'error_code'}
        result = {key: value[key] for key in keys if key in value}
        reject_secret(result)
        return result

    async def advance(self, task_id, after=0, timeout_seconds=30):
        integer(after, 'after', 0, 2**63 - 1)
        if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
                or not 0 < timeout_seconds <= 30):
            raise Fault('invalid_input', 'advance timeout must be greater than zero and at most 30 seconds')
        deadline = time.monotonic() + timeout_seconds
        while True:
            self._expire()
            with self.store.connect() as db:
                row = self._row(db, task_id)
                if not json.loads(row['config']).get('native_write_rules'):
                    return {**self._public(db, row), **self.store.events(task_id, after)}
                self._approval_active(db, task_id)
                if db.execute("SELECT 1 FROM host_approval_attempts WHERE task_id=? AND state IN ('reserved','unknown')", (task_id,)).fetchone():
                    db.execute('BEGIN IMMEDIATE')
                    self._approval_state(db, task_id, 'unknown', 'approval_attempt_unresolved')
                    return {**self._public(db, self._row(db, task_id)), **self.store.events(task_id, after)}
            async with self._ui_lock():
                with self.store.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    row = self._row(db, task_id)
                    if not json.loads(row['config']).get('native_write_rules'):
                        return {**self._public(db, row), **self.store.events(task_id, after)}
                    row, config = self._approval_active(db, task_id)
                    if db.execute("SELECT 1 FROM host_approval_attempts WHERE task_id=? AND state IN ('reserved','unknown')", (task_id,)).fetchone():
                        self._approval_state(db, task_id, 'unknown', 'approval_attempt_unresolved')
                        return {**self._public(db, row), **self.store.events(task_id, after)}
                    self._rate(db, 'advance')
                    db.execute("UPDATE host_jobs SET operation='advance',owner=?,updated_at=? WHERE task_id=?", (self.owner, now(), task_id))
                    paths = json.loads(row['paths'])
                    output_file = str(Path(paths['prompt']).parent / ('approval-snapshot-' + uuid.uuid4().hex + '.json'))
                attempted = False
                authorization = None
                approval_id = None
                status, reason = 'blocked', 'approval_unverified'
                try:
                    identity = self._approval_identity(paths, required=False, deadline=deadline)
                    evidence = await self._approval_call('inspect_approval', paths['native_receipt'], paths['prompt'],
                                                         output_file, deadline=deadline, model=config.get('model', 'Neon'))
                    with self.store.connect() as db:
                        row, config = self._approval_active(db, task_id, owned=True)
                    if evidence.get('state') == 'blocked':
                        code = evidence.get('error_code')
                        if not isinstance(code, str) or not re.fullmatch('[a-z][a-z0-9_]{0,63}', code):
                            code = 'approval_card_unverified'
                        raise Fault(code, 'native confirmation card could not be verified')
                    if (evidence.get('identity_verified') is not True or evidence.get('receipt_id') != row['receipt_id']
                            or evidence.get('prompt_sha256') != config['prompt_sha256']):
                        raise Fault('approval_identity_unverified', 'native task identity is not verified')
                    if identity is None or evidence.get('attestation_sha256') != identity['_sha256']:
                        raise Fault('approval_attestation_required', 'a verified installation attestation is required')
                    if evidence.get('state') == 'no_pending':
                        if Path(output_file).exists() or Path(output_file).is_symlink():
                            raise Fault('approval_snapshot_invalid', 'unexpected snapshot for an absent approval')
                        status, reason = 'no_card', None
                    elif evidence.get('state') == 'pending':
                        card_hash, snapshot_hash, rule_key = self._check_snapshot(row, config, paths, output_file, evidence, deadline=deadline)
                        approval_id = str(uuid.uuid4())
                        authorization = str(Path(paths['prompt']).parent / ('approval-authorization-' + approval_id + '.json'))
                        with self.store.connect() as db:
                            db.execute('BEGIN IMMEDIATE')
                            row, config = self._approval_active(db, task_id, owned=True)
                            if db.execute('SELECT 1 FROM host_approval_attempts WHERE task_id=? AND (rule_key=? OR card_sha256=?)',
                                          (task_id, rule_key, card_hash)).fetchone():
                                raise Fault('approval_already_attempted', 'this card or task rule has already been attempted')
                            # Recheck the private snapshot and filesystem condition at admission.
                            if self._check_snapshot(row, config, paths, output_file, evidence, deadline=deadline) != (card_hash, snapshot_hash, rule_key):
                                raise Fault('approval_snapshot_mismatch', 'approval snapshot changed before admission')
                            issued = time.time()
                            identity = self._approval_identity(paths, deadline=deadline)
                            bounds = [issued + 5, timestamp(config['expires_at']).timestamp()]
                            if identity['expires_at_unix'] is not None:
                                bounds.append(identity['expires_at_unix'])
                            expires = min(bounds)
                            if expires <= issued:
                                raise Fault('expired', 'task authorization has expired')
                            record = {'version': 2, 'attestation_sha256': identity['_sha256'], 'decision': 'allow_once', 'approval_id': approval_id, 'task_id': task_id,
                                      'receipt_id': row['receipt_id'], 'prompt_sha256': config['prompt_sha256'],
                                      'card_sha256': card_hash, 'snapshot_sha256': snapshot_hash,
                                      'issued_at_unix': issued, 'expires_at_unix': expires}
                            db.execute("INSERT INTO host_approval_attempts VALUES(?,?,?,?,?,?,'reserved',?)",
                                       (approval_id, task_id, rule_key, card_hash, snapshot_hash, authorization, now()))
                            self._approval_state(db, task_id, 'waiting', 'approval_attempt_reserved')
                        # Durable reservation precedes the private lease. A crash never repeats it.
                        attempted = True
                        # Serialize lease creation with cancel/accept's write transaction.
                        # A cancellation that wins first prevents creation; one that wins
                        # afterwards sees the committed attempt path and removes the lease.
                        with self.store.connect() as db:
                            db.execute('BEGIN IMMEDIATE')
                            row, config = self._approval_active(db, task_id, owned=True)
                            if self._check_snapshot(row, config, paths, output_file, evidence, deadline=deadline) != (card_hash, snapshot_hash, rule_key):
                                raise Fault('approval_snapshot_mismatch', 'approval snapshot changed before action')
                            lease = CredentialFile(authorization)
                            try:
                                lease.write(record)
                            finally:
                                lease.close()
                        if self._approval_identity(paths, deadline=deadline)['_sha256'] != record['attestation_sha256']:
                            raise Fault('approval_attestation_mismatch', 'installation attestation changed before action')
                        if time.time() >= expires:
                            raise Fault('approval_expired', 'native approval lease expired before action')
                        approved = await self._approval_call('approve', paths['native_receipt'], paths['prompt'],
                                                             authorization, deadline=deadline, model=config.get('model', 'Neon'))
                        if (approved.get('state') == 'approval_pressed' and approved.get('action_attempted') is True
                                and all(approved.get(key) == record[key] for key in ('receipt_id', 'prompt_sha256', 'card_sha256', 'approval_id', 'attestation_sha256'))):
                            status, reason = 'approved', None
                        else:
                            status, reason = 'unknown', 'approval_action_unverified'
                    else:
                        raise Fault('approval_card_unverified', 'native confirmation card could not be verified')
                except asyncio.CancelledError:
                    status, reason = ('unknown' if attempted else 'blocked'), 'advance_cancelled'
                    raise
                except asyncio.TimeoutError:
                    status, reason = ('unknown' if attempted else 'blocked'), 'approval_timeout'
                except Fault as exc:
                    status, reason = ('unknown' if attempted else 'blocked'), exc.code
                except Exception:
                    status, reason = ('unknown' if attempted else 'blocked'), 'approval_failed'
                finally:
                    if authorization and not self._remove_authorization(authorization):
                        status, reason = 'unknown', 'authorization_cleanup_failed'
                    with self.store.connect() as db:
                        db.execute('BEGIN IMMEDIATE')
                        if approval_id:
                            db.execute('UPDATE host_approval_attempts SET state=? WHERE approval_id=?',
                                       ('pressed' if status == 'approved' else 'unknown', approval_id))
                        self._approval_state(db, task_id, status, reason)
                        db.execute("UPDATE host_jobs SET owner=NULL,operation=NULL,updated_at=? WHERE task_id=? AND owner=? AND operation='advance'",
                                   (now(), task_id, self.owner))
            if status == 'approved':
                remaining = max(0, deadline - time.monotonic())
                if remaining > 0:
                    return await self.wait(task_id, after, remaining)
                return self.result(task_id, after)
            if status == 'no_card':
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self.result(task_id, after)
                waited = await self.wait(task_id, after, min(2.0, remaining))
                if waited.get('events') or (deadline - time.monotonic()) <= 1.0:
                    return waited
                continue
            return self.result(task_id, after)
