"""Persisted send-admission facts and evidence-only recovery of unsent drafts."""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from .policy import Fault, now, timestamp
from .prompts import read_text_file
from .store import canonical

PREPARE_PHASES = {'preparing', 'prepare_preflight', 'prepare_new', 'prepare', 'prepared',
                  'prepared_unsent', 'prepare_unknown'}
BASE_ARTIFACTS = {'capability.json', 'contract.txt', 'prompt.txt'}


class UnsentRecoveryMixin:
    @staticmethod
    def migrate_unsent(db):
        columns = {row[1] for row in db.execute('PRAGMA table_info(host_jobs)')}
        for name, kind in [('first_failure_code', 'TEXT'), ('first_failure_phase', 'TEXT'),
                           ('native_phase', 'TEXT'), ('send_admitted', 'INTEGER'),
                           ('prepare_evidence', 'TEXT'), ('recovery_basis', 'TEXT')]:
            if name not in columns:
                db.execute(f'ALTER TABLE host_jobs ADD COLUMN {name} {kind}')
        # Legacy NULL is unknown, never an implicit false. Keep the pre-restart
        # state for contradiction checks; an old latest error is not its first error.
        db.execute("UPDATE host_jobs SET native_phase='legacy_'||state WHERE native_phase IS NULL")

    @staticmethod
    def remember_failure(db, task_id, code, phase):
        code = code if isinstance(code, str) and re.fullmatch('[a-z][a-z0-9_]{0,63}', code) else 'native_operation_failed'
        phase = phase if isinstance(phase, str) and re.fullmatch('[a-z][a-z0-9_]{0,63}', phase) else 'unknown'
        db.execute('UPDATE host_jobs SET first_failure_code=COALESCE(first_failure_code,?), '
                   'first_failure_phase=COALESCE(first_failure_phase,?) WHERE task_id=?', (code, phase, task_id))

    @staticmethod
    def unsent_public(row):
        evidence = json.loads(row['prepare_evidence']) if row['prepare_evidence'] else None
        if row['recovery_basis'] == 'typed_prepare_no_effect':
            kind = 'prepare_no_effect_verified'
        elif row['recovery_basis']:
            kind = 'unsent_context_verified'
        elif row['send_admitted'] == 1 or (row['send_admitted'] is None and row['receipt_id']):
            kind = 'send_admitted_or_unknown'
        elif row['send_admitted'] is None:
            kind = 'legacy_unsent_unverified'
        elif row['submit_key']:
            kind = 'prepare_unsent_draft_possible'
        else:
            kind = 'not_submitted'
        blocker = ('Native helper Accessibility is unavailable in this execution context; no automatic retry or system permission change was performed.'
                   if row['first_failure_code'] == 'accessibility_permission_required' else None)
        return {'first_failure_code': row['first_failure_code'], 'first_failure_phase': row['first_failure_phase'],
                'first_failure_known': row['first_failure_code'] is not None,
                'native_phase': row['native_phase'],
                'send_admitted': None if row['send_admitted'] is None else bool(row['send_admitted']),
                'prepare_evidence': evidence, 'recovery_basis': row['recovery_basis'],
                'recovery_kind': kind, 'native_blocker': blocker}

    @staticmethod
    def no_effect(evidence):
        return (evidence.get('preparation_no_effect') is True and evidence.get('submitted') is False
                and evidence.get('preparation_verified') is not True and not evidence.get('receipt_id')
                and evidence.get('ui_mutation_possible') is False and evidence.get('send_attempted') is False
                and evidence.get('unsent_verified') is True
                and evidence.get('native_phase') in ('prepare_preflight', 'prepare_new'))

    def prepare_new_unsent(self, db, row, paths):
        """Strict proof that a cancelled prepare_new failure never pasted or sent a prompt."""
        try:
            evidence = json.loads(row['prepare_evidence']) if row['prepare_evidence'] else None
        except (TypeError, ValueError):
            return False
        if not isinstance(evidence, dict):
            return False
        return (row['native_phase'] == 'prepare_new'
                and evidence.get('native_phase') == 'prepare_new'
                and evidence.get('submitted') is False
                and evidence.get('preparation_verified') is not True
                and not evidence.get('receipt_id')
                and evidence.get('send_attempted') is False
                and evidence.get('unsent_verified') is True
                and self.no_effect_consistent(db, row, paths))

    def no_effect_consistent(self, db, row, paths):
        """Typed no-UI proof still cannot override contradictory persisted facts."""
        slot = db.execute('SELECT task_id FROM host_slot WHERE task_id=?', (row['task_id'],)).fetchone()
        if (row['send_admitted'] != 0 or row['receipt_id'] is not None or row['conversation_id'] is not None
                or not slot):
            return False
        if db.execute('SELECT 1 FROM events WHERE task_id=? LIMIT 1', (row['task_id'],)).fetchone():
            return False
        if db.execute('SELECT 1 FROM host_approval_attempts WHERE task_id=? LIMIT 1', (row['task_id'],)).fetchone():
            return False
        try:
            directory = Path(self.policy.private_dir) / row['task_id']
            if Path(paths['prompt']).parent != directory:
                return False
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o700):
                return False
            # Missing local input explains a preflight rejection; an unexpected
            # receipt/attempt/output is a contradiction, not a reason to clear.
            return not ({item.name for item in directory.iterdir()} - BASE_ARTIFACTS)
        except (OSError, TypeError, KeyError):
            return False

    def unsent_candidate(self, db, row, paths):
        """Return (basis, denial). No missing file is itself a no-send proof."""
        if row['send_admitted'] not in (None, 0):
            return None, 'send_was_admitted'
        legacy = row['send_admitted'] is None
        if (not row['submit_key'] or not row['artifacts_ready']
                or row['state'] != 'recovery_required'
                or row['conversation_id'] is not None):
            return None, 'unsent_admission_unverified'
        if legacy:
            if row['receipt_id'] is not None or row['native_phase'] != 'legacy_recovery_required':
                return None, 'unsent_legacy_admission_unverified'
        elif row['native_phase'] not in PREPARE_PHASES:
            return None, 'unsent_admission_unverified'
        if db.execute('SELECT 1 FROM events WHERE task_id=? LIMIT 1', (row['task_id'],)).fetchone():
            return None, 'unsent_event_conflict'
        if db.execute('SELECT 1 FROM host_approval_attempts WHERE task_id=? LIMIT 1', (row['task_id'],)).fetchone():
            return None, 'unsent_approval_conflict'
        try:
            task = self.store.task(row['task_id'], active=False)
            if task.get('authorization_mode') != 'capability' or re.fullmatch('host-[0-9a-f]{32}', row['task_id']) is None:
                return None, 'unsent_legacy_origin_unverified'
            directory = Path(self.policy.private_dir) / row['task_id']
            expected = {'prompt': directory / 'prompt.txt', 'contract': directory / 'contract.txt',
                        'capability': directory / 'capability.json', 'native_receipt': directory / 'native-receipt.json'}
            if set(paths) != set(expected) or any(Path(paths[k]) != v for k, v in expected.items()):
                return None, 'unsent_artifacts_unverified'
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o700):
                return None, 'unsent_artifacts_unverified'
            names = {item.name for item in directory.iterdir()}
            if legacy and names != BASE_ARTIFACTS:
                return None, 'unsent_artifacts_conflict'
            if not legacy and (not BASE_ARTIFACTS <= names or names - BASE_ARTIFACTS - {'native-receipt.json'}):
                return None, 'unsent_artifacts_conflict'
            prompt = read_text_file(paths['prompt'], 131072, private=True)
            config = json.loads(row['config'])
            if hashlib.sha256(prompt.encode()).hexdigest() != config.get('prompt_sha256'):
                return None, 'unsent_prompt_changed'
            if row['receipt_id'] is not None:
                rid = row['receipt_id']
                if not isinstance(rid, str) or re.fullmatch('[A-Za-z0-9-]{1,64}', rid) is None:
                    return None, 'unsent_receipt_unverified'
                marker = Path('/private/tmp') / f'gemini-task-send-{os.getuid()}-{rid}.attempt'
                if os.path.lexists(marker):
                    return None, 'unsent_send_marker_conflict'
            if 'native-receipt.json' in names:
                from .native_approval import strict_json
                receipt = strict_json(read_text_file(paths['native_receipt'], 131072, private=True))
                if (not isinstance(receipt, dict) or receipt.get('submitted') is not False
                        or receipt.get('state') not in ('prepared', 'blocked')
                        or (receipt.get('state') == 'prepared' and
                            (receipt.get('receipt_id') != row['receipt_id'] or receipt.get('prompt_sha256') != config['prompt_sha256']))):
                    return None, 'unsent_receipt_conflict'
            return ('legacy_receipt_admission_invariant' if legacy else 'persisted_no_send_admission'), None
        except (Fault, OSError, ValueError, TypeError, KeyError):
            return None, 'unsent_artifacts_unverified'

    @staticmethod
    def empty_context(evidence, row, paths):
        try:
            prompt = read_text_file(paths['prompt'], 131072, private=True)
            return (evidence.get('state') == 'unsent_context_empty'
                    and evidence.get('task_id') == row['task_id']
                    and evidence.get('prompt_sha256') == hashlib.sha256(prompt.encode()).hexdigest()
                    and evidence.get('prompt_length') == len(prompt.encode())
                    and evidence.get('unsent_context_verified') is True
                    and evidence.get('unsent_draft_present') is False
                    and evidence.get('cleanup_verified') is True and evidence.get('running') is False
                    and type(evidence.get('pid')) is int and evidence['pid'] > 0
                    and evidence.get('version') == '1.150.3.1601'
                    and evidence.get('observation_basis') in ('fresh_task_no_chips_two_snapshots', 'fresh_chat_empty_two_snapshots'))
        except (Fault, OSError, ValueError, TypeError):
            return False

    async def observe_unsent(self, task_id):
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
                paths = json.loads(row['paths'])
                basis, denial = self.unsent_candidate(db, row, paths)
                if not basis:
                    db.execute('UPDATE host_jobs SET error_code=?,updated_at=? WHERE task_id=?', (denial, now(), task_id))
                    return self._public(db, self._row(db, task_id))
                db.execute("UPDATE host_jobs SET owner=?,operation='inspect_unsent',updated_at=? WHERE task_id=?", (self.owner, now(), task_id))
            import asyncio
            try:
                evidence = await self._call('inspect_unsent', paths['prompt'], task_id)
            except asyncio.CancelledError:
                self._abandoned(task_id, 'inspect_unsent')
                raise
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, task_id)
                slot = db.execute('SELECT task_id FROM host_slot WHERE task_id=?', (task_id,)).fetchone()
                if row['operation'] != 'inspect_unsent' or row['owner'] != self.owner or not slot:
                    return self._public(db, row)
                checked, denial = self.unsent_candidate(db, row, paths)
                revoked = bool(db.execute('SELECT revoked FROM tasks WHERE task_id=?', (task_id,)).fetchone()['revoked'])
                if checked == basis and self.empty_context(evidence, row, paths):
                    expired = timestamp(json.loads(row['config'])['expires_at']) <= timestamp(now())
                    self._finish(db, task_id, 'cancelled' if row['cancel_requested'] or (revoked and not expired) else 'expired' if expired else 'failed')
                    db.execute('UPDATE host_jobs SET recovery_basis=? WHERE task_id=?', (basis + '_and_fresh_empty_context', task_id))
                elif checked == basis and row['cancel_requested'] and revoked and self.prepare_new_unsent(db, row, paths):
                    self._finish(db, task_id, 'cancelled')
                    db.execute('UPDATE host_jobs SET recovery_basis=? WHERE task_id=?', ('prepare_new_unsent_before_paste', task_id))
                else:
                    error = denial or evidence.get('error_code') or ('unsent_task_draft_present' if evidence.get('unsent_draft_present') is True else 'unsent_context_unverified')
                    db.execute("UPDATE host_jobs SET state='recovery_required',owner=NULL,operation=NULL,error_code=?,updated_at=? WHERE task_id=?", (error, now(), task_id))
                return self._public(db, self._row(db, task_id))
