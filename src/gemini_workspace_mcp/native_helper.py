"""Bounded, fixed-command adapter with explicit native identity evidence."""
import asyncio
import hashlib
import json
import math
import os
import re
import stat
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

from .installation_identity import load_attestation

from .capabilities import contains_secret
from .host_policy import ALLOWED_MODELS, helper_digest
from .policy import Fault


def _result(*, preparation_verified=False, submitted=False, running_verified=False,
            stop_verified=False, receipt_id=None, conversation_id=None, error_code=None):
    return dict(preparation_verified=preparation_verified, submitted=submitted,
                running_verified=running_verified, stop_verified=stop_verified,
                receipt_id=receipt_id, conversation_id=conversation_id, error_code=error_code)


class NativeHelper:
    def __init__(self, policy):
        self.policy = policy

    def _check_helper(self):
        try:
            return helper_digest(self.policy.helper_path) == self.policy.helper_sha256
        except (OSError, Fault):
            return False

    def _expected_model(self, model):
        """Task-bound model; only an explicit None falls back to the policy default."""
        expected = self.policy.default_model if model is None else model
        if not isinstance(expected, str) or expected not in ALLOWED_MODELS:
            raise ValueError()
        return expected

    def _path(self, value, *, existing, max_bytes=131072):
        raw = Path(value)
        if not raw.is_absolute() or raw.is_symlink() or raw.parent.is_symlink():
            raise ValueError()
        directory = raw.parent.resolve(strict=True)
        private = Path(self.policy.private_dir).resolve(strict=True)
        if directory != private and private not in directory.parents:
            raise ValueError()
        st = directory.stat()
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise ValueError()
        path = directory / raw.name
        if existing:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > max_bytes:
                    raise ValueError()
                data = f.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ValueError()
            return path, data
        if os.path.lexists(path):
            raise ValueError()
        return path, None

    @staticmethod
    def _failure_payload(payload, fallback='helper_failed'):
        """Keep typed diagnostics only; helper detail and raw output stay private."""
        safe = {}
        if isinstance(payload, dict):
            error = payload.get('error')
            code = error.get('code') if isinstance(error, dict) else payload.get('code')
            for key in ('state', 'stage'):
                value = payload.get(key)
                if (isinstance(value, str) and not contains_secret(value)
                        and re.fullmatch('[a-z][a-z0-9_]{0,63}', value)):
                    safe[key] = value
            for key in ('ok', 'ui_mutation_possible', 'submitted'):
                if type(payload.get(key)) is bool:
                    safe[key] = payload[key]
            if 'submitted' in payload and payload['submitted'] is None:
                safe['submitted'] = None
            raw_models = payload.get('available_models')
            if isinstance(raw_models, list):
                avail = []
                for item in raw_models:
                    if isinstance(item, str) and item in ALLOWED_MODELS and item not in avail:
                        avail.append(item)
                safe['available_models'] = avail
        else:
            code = None
        safe['code'] = NativeHelper._safe_approval_error(code, fallback)
        return safe

    @staticmethod
    def _local_failure(code, stage):
        return {'ok': False, 'state': 'blocked', 'ui_mutation_possible': False,
                'submitted': False, 'code': code, 'stage': stage}, code

    async def _invoke(self, *args):
        if not self._check_helper():
            return self._local_failure('helper_integrity_failed', 'helper_preflight')
        try:
            proc = await asyncio.create_subprocess_exec(str(self.policy.helper_path), *args,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        except OSError:
            return self._local_failure('helper_unavailable', 'helper_launch')
        async def consume():
            output = await proc.stdout.read(65537)
            if len(output) > 65536:
                raise ValueError()
            await proc.wait()
            return output
        try:
            output = await asyncio.wait_for(consume(), timeout=self.policy.helper_timeout_seconds)
            if proc.returncode != 0:
                try:
                    payload = self._failure_payload(self._strict_json(output))
                    return payload, payload['code']
                except (ValueError, AttributeError, TypeError):
                    return None, 'helper_failed'
            payload = self._strict_json(output)
            if payload.get('ok') is False:
                payload = self._failure_payload(payload)
                return payload, payload['code']
            return payload, None
        except asyncio.CancelledError:
            if proc.returncode is None:
                proc.kill()
            await proc.wait()
            raise
        except (asyncio.TimeoutError, ValueError, UnicodeDecodeError):
            if proc.returncode is None:
                proc.kill()
            await proc.wait()
            return None, 'helper_timeout_or_invalid_output'

    @staticmethod
    def _prepare_result(phase, *, no_effect=False, helper_payload=None, **result):
        # These fixed commands are new -> prepare only. UI effects are a separate
        # claim from the fact that this adapter has not attempted send.
        evidence = {**_result(**result), 'phase': phase, 'native_phase': phase,
                    'preparation_no_effect': no_effect, 'ui_mutation_possible': not no_effect,
                    'unsent_verified': True, 'send_attempted': False}
        safe = NativeHelper._failure_payload(helper_payload)
        if 'stage' in safe:
            evidence['helper_stage'] = safe['stage']
        if 'available_models' in safe:
            evidence['available_models'] = safe['available_models']
        return evidence

    def _ui_flags(self, *, restore=False):
        flags = []
        idle = getattr(self.policy, 'idle_guard_seconds', 0.0)
        if isinstance(idle, (int, float)) and not isinstance(idle, bool) and float(idle) > 0:
            flags.extend(['--min-idle-seconds', str(float(idle))])
        if getattr(self.policy, 'auto_activate_app', False):
            flags.append('--auto-activate')
        if restore and getattr(self.policy, 'restore_previous_app', False):
            flags.append('--restore-previous-app')
        return flags

    async def prepare(self, prompt_file, receipt_file, *, model=None):
        try:
            expected_model = self._expected_model(model)
        except ValueError:
            return self._prepare_result('prepare_preflight', no_effect=True, error_code='invalid_model')
        try:
            prompt, data = self._path(prompt_file, existing=True)
            receipt, _ = self._path(receipt_file, existing=False)
            if not data or len(data) > 131072:
                raise ValueError()
            data.decode('utf-8')
        except (OSError, TypeError, ValueError, UnicodeDecodeError):
            return self._prepare_result('prepare_preflight', no_effect=True, error_code='invalid_private_path')
        new_args = ['new', '--timeout', str(self.policy.helper_timeout_seconds), *self._ui_flags(restore=False)]
        if getattr(self.policy, 'max_concurrent_tasks', 1) > 1:
            new_args.append('--allow-background-running')
        fresh, error = await self._invoke(*new_args)
        if error:
            safe = self._failure_payload(fresh, self._safe_approval_error(error, 'helper_failed'))
            no_effect = (safe.get('ok') is False and safe.get('state') == 'blocked'
                         and safe.get('ui_mutation_possible') is False and safe.get('submitted') is False)
            local = ((error == 'helper_integrity_failed' and safe.get('stage') == 'helper_preflight')
                     or (error == 'helper_unavailable' and safe.get('stage') == 'helper_launch'))
            return self._prepare_result('prepare_preflight' if local else 'prepare_new',
                                        no_effect=no_effect, helper_payload=safe,
                                        error_code=self._safe_approval_error(error, 'helper_failed'))
        if (not isinstance(fresh, dict) or fresh.get('ok') is not True
                or fresh.get('state') != 'new_draft_observed' or fresh.get('mode') != 'Task'):
            return self._prepare_result('prepare_new', error_code='fresh_task_unverified')
        result, error = await self._invoke('prepare', '--prompt-file', str(prompt), '--model', expected_model,
                                           '--receipt', str(receipt), '--timeout', str(self.policy.helper_timeout_seconds))
        if error:
            return self._prepare_result('prepare', helper_payload=result,
                                        error_code=self._safe_approval_error(error, 'helper_failed'))
        try:
            _, receipt_data = self._path(receipt, existing=True)
            record = self._strict_json(receipt_data)
            rid = result.get('receipt_id') if isinstance(result, dict) else None
            if (not isinstance(result, dict) or result.get('ok') is not True or result.get('state') != 'prepared'
                    or result.get('submitted') is not False or result.get('mode') != 'Task'
                    or result.get('model') != expected_model
                    or result.get('conversation_context') != 'fresh_task_no_chips_observed'
                    or record.get('conversation_context') != 'fresh_task_no_chips_observed'
                    or not isinstance(rid, str)
                    or not re.fullmatch('[A-Za-z0-9-]{1,64}', rid)
                    or record.get('receipt_id') != rid or record.get('ok') is not True
                    or record.get('state') != 'prepared' or record.get('submitted') is not False
                    or record.get('mode') != 'Task' or record.get('model') != expected_model
                    or record.get('prompt_sha256') != hashlib.sha256(data).hexdigest()
                    or result.get('prompt_sha256') != record.get('prompt_sha256')
                    or record.get('prompt_length') != len(data) or result.get('prompt_length') != len(data)):
                raise ValueError()
        except (OSError, TypeError, ValueError, UnicodeDecodeError):
            return self._prepare_result('prepare', error_code='prepare_receipt_unverified')
        return self._prepare_result('prepared', preparation_verified=True, receipt_id=rid)

    async def inspect_unsent(self, prompt_file, task_id):
        """Read-only fresh-context proof, never a replacement for send admission checks."""
        blocked = {'state': 'blocked', 'unsent_context_verified': False,
                   'unsent_draft_present': None, 'cleanup_verified': False,
                   'task_id': None, 'prompt_sha256': None, 'prompt_length': None,
                   'running': None, 'pid': None, 'version': None, 'observation_basis': None}
        try:
            if (not isinstance(task_id, str) or contains_secret(task_id)
                    or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', task_id)):
                raise ValueError()
            prompt, data = self._path(prompt_file, existing=True)
            if not data:
                raise ValueError()
            text = data.decode('utf-8')
            if not re.search(r'(?<![A-Za-z0-9_.:-])' + re.escape(task_id) + r'(?![A-Za-z0-9_.:-])', text):
                raise ValueError()
            prompt_hash = hashlib.sha256(data).hexdigest()
        except (OSError, TypeError, ValueError, UnicodeError):
            return {**blocked, 'error_code': 'invalid_unsent_context'}
        bound = {**blocked, 'task_id': task_id, 'prompt_sha256': prompt_hash, 'prompt_length': len(data)}
        result, error = await self._invoke('inspect-unsent', '--task-id', task_id,
                                          '--prompt-file', str(prompt), '--timeout',
                                          str(self.policy.helper_timeout_seconds))
        if error:
            safe = self._failure_payload(result)
            return {**bound, 'error_code': self._safe_approval_error(error, 'unsent_inspection_failed'),
                    **({'helper_stage': safe['stage']} if 'stage' in safe else {})}
        required = {'ok', 'state', 'task_id', 'prompt_sha256', 'prompt_length', 'context_verified',
                    'task_draft_present', 'cleanup_verified', 'running', 'pid', 'version', 'observation_basis'}
        if (not isinstance(result, dict) or set(result) != required or contains_secret(result)
                or result.get('ok') is not True or result.get('context_verified') is not True
                or result.get('task_id') != task_id or result.get('prompt_sha256') != prompt_hash
                or type(result.get('prompt_length')) is not int or result.get('prompt_length') != len(data)
                or result.get('running') is not False
                or type(result.get('pid')) is not int or not 0 < result['pid'] < 2 ** 31
                or result.get('version') != '1.150.3.1601'
                or result.get('observation_basis') not in ('fresh_task_no_chips_two_snapshots', 'fresh_chat_empty_two_snapshots')):
            return {**bound, 'error_code': 'unsent_context_unverified'}
        empty = (result['state'] == 'unsent_context_empty' and result['task_draft_present'] is False
                 and result['cleanup_verified'] is True)
        # A Chat observation proves only an empty context; Task draft reporting
        # retains its original basis and can never be downgraded into cleanup.
        present = (result['observation_basis'] == 'fresh_task_no_chips_two_snapshots'
                   and result['state'] == 'unsent_task_draft_present' and result['task_draft_present'] is True
                   and result['cleanup_verified'] is False)
        if not (empty or present):
            return {**bound, 'error_code': 'unsent_context_unverified'}
        return {**bound, 'state': result['state'], 'unsent_context_verified': True,
                'unsent_draft_present': present, 'cleanup_verified': empty, 'running': False,
                'pid': result['pid'], 'version': result['version'],
                'observation_basis': result['observation_basis'], 'error_code': None}

    async def send(self, prompt_file, receipt_file, *, model=None):
        try:
            expected_model = self._expected_model(model)
            prompt, data = self._path(prompt_file, existing=True)
            receipt, receipt_data = self._path(receipt_file, existing=True)
            record = json.loads(receipt_data)
            rid, prompt_hash = record['receipt_id'], record['prompt_sha256']
            if (record.get('state') != 'prepared' or record.get('ok') is not True
                    or record.get('submitted') is not False or record.get('mode') != 'Task'
                    or record.get('model') != expected_model
                    or record.get('conversation_context') != 'fresh_task_no_chips_observed'
                    or not isinstance(rid, str) or not re.fullmatch('[A-Za-z0-9-]{1,64}', rid)
                    or prompt_hash != hashlib.sha256(data).hexdigest() or record.get('prompt_length') != len(data)
                    or type(record.get('pid')) is not int or record['pid'] <= 0):
                raise ValueError()
        except (OSError, TypeError, ValueError, KeyError, UnicodeDecodeError):
            return _result(error_code='invalid_receipt')
        if not self._check_helper():
            return _result(error_code='helper_integrity_failed')
        result, error = await self._invoke('send', '--prompt-file', str(prompt), '--receipt', str(receipt),
                                           '--timeout', str(self.policy.helper_timeout_seconds),
                                           *self._ui_flags(restore=True))
        # Once the helper was invoked, errors cannot prove that the send did not occur.
        if error:
            return _result(submitted=None, receipt_id=rid, error_code=error)
        if (result.get('ok') is not True or result.get('state') != 'submission_observed'
                or result.get('submitted') is not True or result.get('running') is not True
                or result.get('evidence') != 'stop_control_and_empty_composer'
                or result.get('prompt_sha256') != prompt_hash or result.get('pid') != record['pid']):
            return _result(submitted=None, receipt_id=rid, error_code='submission_unverified')
        return _result(submitted=True, running_verified=True, receipt_id=rid)

    async def status(self, receipt_file, prompt_file=None, *, model=None):
        try:
            expected_model = self._expected_model(model)
            receipt, data = self._path(receipt_file, existing=True)
            prompt, prompt_data = self._path(prompt_file, existing=True)
            record = json.loads(data)
            rid, prompt_hash = record['receipt_id'], record['prompt_sha256']
            if hashlib.sha256(prompt_data).hexdigest() != prompt_hash or record.get('prompt_length') != len(prompt_data):
                raise ValueError()
            if (not isinstance(rid, str) or not re.fullmatch('[A-Za-z0-9-]{1,64}', rid)
                    or not isinstance(prompt_hash, str) or not re.fullmatch('[0-9a-f]{64}', prompt_hash)
                    or record.get('model') != expected_model):
                raise ValueError()
        except (OSError, TypeError, ValueError, KeyError, UnicodeDecodeError):
            return _result(submitted=None, error_code='invalid_receipt')
        result, error = await self._invoke('observe', '--receipt', str(receipt), '--prompt-file', str(prompt), '--timeout',
                                           str(self.policy.helper_timeout_seconds))
        if error:
            return _result(submitted=None, error_code=error)
        completed = (result.get('completion_observed') is True
                     and result.get('failure_observed', False) is False
                     and result.get('stop_basis') in (None, 'native_completed_turn'))
        failed = (result.get('completion_observed') is False and result.get('failure_observed') is True
                  and result.get('stop_basis') == 'native_failed_turn')
        if (result.get('ok') is not True or result.get('state') != 'task_stopped_verified'
                or result.get('task_stopped_verified') is not True or result.get('identity_verified') is not True
                or result.get('receipt_id') != rid or result.get('prompt_sha256') != prompt_hash
                or result.get('message_binding') != 'latest_unique_user_message'
                or not (completed or failed)):
            return _result(submitted=None, error_code='status_identity_unavailable')
        conversation_id = result.get('conversation_id')
        if not isinstance(conversation_id, str) or contains_secret(conversation_id) or not re.fullmatch('[A-Za-z0-9_-]{1,128}', conversation_id):
            conversation_id = None
        return {**_result(submitted=True, stop_verified=True, receipt_id=rid, conversation_id=conversation_id),
                'completion_observed': completed, 'failure_observed': failed,
                'stop_basis': 'native_failed_turn' if failed else 'native_completed_turn'}

    @staticmethod
    def _strict_json(data):
        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError()
                result[key] = value
            return result
        def invalid_constant(_):
            raise ValueError()
        result = json.loads(data, object_pairs_hook=pairs, parse_constant=invalid_constant)
        if not isinstance(result, dict):
            raise ValueError()
        return result

    @staticmethod
    def _hash(value):
        return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None

    @staticmethod
    def _safe_approval_error(code, fallback):
        if isinstance(code, str) and not contains_secret(code) and re.fullmatch('[a-z][a-z0-9_]{0,63}', code):
            return code
        return fallback

    def _approval_context(self, receipt_file, prompt_file, *, model=None):
        expected_model = self._expected_model(model)
        receipt, receipt_bytes = self._path(receipt_file, existing=True)
        prompt, prompt_bytes = self._path(prompt_file, existing=True)
        record = self._strict_json(receipt_bytes)
        rid, prompt_hash = record['receipt_id'], record['prompt_sha256']
        if (not isinstance(rid, str) or str(uuid.UUID(rid)) != rid.lower()
                or not self._hash(prompt_hash) or not prompt_bytes
                or record.get('ok') is not True or record.get('state') != 'prepared'
                or record.get('submitted') is not False or record.get('mode') != 'Task'
                or record.get('model') != expected_model
                or record.get('conversation_context') != 'fresh_task_no_chips_observed'
                or type(record.get('pid')) is not int or record['pid'] <= 0
                or record.get('prompt_length') != len(prompt_bytes)
                or hashlib.sha256(prompt_bytes).hexdigest() != prompt_hash):
            raise ValueError()
        prompt_bytes.decode('utf-8')
        return receipt, prompt, rid, prompt_hash

    def _installation_identity(self, receipt_file, *, required=True):
        directory = getattr(self.policy, 'control_dir', None)
        if directory is None and getattr(self.policy, 'native_approval_attestation', None):
            raise ValueError()
        identity = load_attestation(self.policy, SimpleNamespace(directory=Path(directory)) if directory else None)
        if identity is None:
            if required:
                raise ValueError()
            return None
        _, raw = self._path(receipt_file, existing=True)
        receipt = self._strict_json(raw)
        if ((identity['app_pid'] is not None and receipt.get('pid') != identity['app_pid'])
                or receipt.get('version') != identity['app_version']):
            raise ValueError()
        return identity

    def _identity_arguments(self, identity):
        if identity is None:
            return ()
        return ('--attestation-file', str(self.policy.native_approval_attestation),
                '--attestation-sha256', identity['_sha256'])

    async def inspect_approval(self, receipt_file, prompt_file, output_file, *, model=None):
        """Read one task-bound card into a private file; return only safe metadata."""
        blocked = {'state': 'blocked', 'identity_verified': False}
        try:
            receipt, prompt, rid, prompt_hash = self._approval_context(receipt_file, prompt_file, model=model)
            output, _ = self._path(output_file, existing=False)
            identity = self._installation_identity(receipt_file, required=False)
        except (OSError, TypeError, ValueError, KeyError, UnicodeError, Fault):
            return {**blocked, 'error_code': 'invalid_approval_paths'}
        if not self._check_helper():
            return {**blocked, 'error_code': 'helper_integrity_failed'}
        result, error = await self._invoke('inspect-approval', '--receipt', str(receipt),
                                           '--prompt-file', str(prompt), '--output', str(output),
                                           *self._identity_arguments(identity), '--timeout', str(self.policy.helper_timeout_seconds))
        if error:
            return {**blocked, 'error_code': self._safe_approval_error(error, 'approval_inspection_failed')}
        if identity is None:
            return {**blocked, 'error_code': 'approval_attestation_required'}
        common = {'ok', 'state', 'identity_verified', 'receipt_id', 'prompt_sha256', 'attestation_sha256'}
        try:
            if (not isinstance(result, dict) or contains_secret(result)
                    or result.get('ok') is not True or result.get('identity_verified') is not True
                    or result.get('receipt_id') != rid or result.get('prompt_sha256') != prompt_hash
                    or result.get('attestation_sha256') != identity['_sha256']):
                raise ValueError()
            if result.get('state') == 'no_pending':
                if set(result) != common or os.path.lexists(output):
                    raise ValueError()
                return {'state': 'no_pending', 'identity_verified': True,
                        'receipt_id': rid, 'prompt_sha256': prompt_hash, 'attestation_sha256': identity['_sha256']}
            if (result.get('state') != 'pending' or set(result) != common | {'card_sha256', 'snapshot_sha256'}
                    or not self._hash(result.get('card_sha256')) or not self._hash(result.get('snapshot_sha256'))):
                raise ValueError()
            _, snapshot_bytes = self._path(output, existing=True, max_bytes=8 * 1024 * 1024)
            if hashlib.sha256(snapshot_bytes).hexdigest() != result['snapshot_sha256']:
                raise ValueError()
            snapshot = self._strict_json(snapshot_bytes)
            if (snapshot.get('version') != 2 or type(snapshot.get('version')) is not int
                    or snapshot.get('state') != 'pending' or snapshot.get('identity_verified') is not True
                    or snapshot.get('receipt_id') != rid or snapshot.get('prompt_sha256') != prompt_hash
                    or snapshot.get('message_binding') != 'latest_unique_user_message'
                    or snapshot.get('card_sha256') != result['card_sha256']
                    or snapshot.get('attestation_sha256') != identity['_sha256']
                    or snapshot.get('server_observed') is not False
                    or snapshot.get('provenance_basis') != 'randomized_installation_tool'
                    or snapshot.get('canonical_tool') != identity['canonical_tool']
                    or snapshot.get('observed_label') != identity['observed_label']):
                raise ValueError()
        except (OSError, TypeError, ValueError, KeyError, UnicodeError):
            return {**blocked, 'error_code': 'approval_snapshot_unverified'}
        return {'state': 'pending', 'identity_verified': True, 'receipt_id': rid,
                'prompt_sha256': prompt_hash, 'card_sha256': result['card_sha256'],
                'snapshot_sha256': result['snapshot_sha256'], 'attestation_sha256': identity['_sha256']}

    async def approve(self, receipt_file, prompt_file, approval_file, *, model=None):
        """Attempt one bound approval. Any failure after invocation remains unknown."""
        blocked = {'state': 'blocked', 'action_attempted': False}
        try:
            receipt, prompt, rid, prompt_hash = self._approval_context(receipt_file, prompt_file, model=model)
            identity = self._installation_identity(receipt_file)
            approval, approval_bytes = self._path(approval_file, existing=True)
            record = self._strict_json(approval_bytes)
            required = {'version', 'decision', 'approval_id', 'task_id', 'receipt_id', 'prompt_sha256',
                        'card_sha256', 'snapshot_sha256', 'issued_at_unix', 'expires_at_unix', 'attestation_sha256'}
            if (set(record) != required or contains_secret(record)
                    or type(record['version']) is not int or record['version'] != 2
                    or record['attestation_sha256'] != identity['_sha256']
                    or record['decision'] != 'allow_once' or record['receipt_id'] != rid
                    or record['prompt_sha256'] != prompt_hash
                    or not self._hash(record['card_sha256']) or not self._hash(record['snapshot_sha256'])
                    or not isinstance(record['approval_id'], str)
                    or str(uuid.UUID(record['approval_id'])) != record['approval_id'].lower()
                    or not isinstance(record['task_id'], str)
                    or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', record['task_id'])):
                raise ValueError()
            issued, expires = record['issued_at_unix'], record['expires_at_unix']
            if (type(issued) not in (int, float) or type(expires) not in (int, float)
                    or not math.isfinite(issued) or not math.isfinite(expires)
                    or not 0 < expires - issued <= 5 or not issued <= time.time() < expires
                    or expires > identity['expires_at_unix']):
                raise ValueError()
        except (OSError, TypeError, ValueError, KeyError, UnicodeError, OverflowError, Fault):
            return {**blocked, 'error_code': 'invalid_approval_authorization'}
        if not self._check_helper():
            return {**blocked, 'error_code': 'helper_integrity_failed'}
        binding = {key: record[key] for key in ('receipt_id', 'prompt_sha256', 'card_sha256', 'approval_id', 'attestation_sha256')}
        result, error = await self._invoke('approve', '--receipt', str(receipt), '--prompt-file', str(prompt),
                                           '--approval-file', str(approval), *self._identity_arguments(identity), '--timeout',
                                           str(self.policy.helper_timeout_seconds))
        unknown = {'state': 'unknown', 'action_attempted': None, **binding}
        if error:
            return {**unknown, 'error_code': self._safe_approval_error(error, 'approval_result_unknown')}
        if (not isinstance(result, dict) or set(result) != {'ok', 'state', 'action_attempted', *binding}
                or contains_secret(result) or result.get('ok') is not True
                or result.get('state') != 'approval_pressed' or result.get('action_attempted') is not True
                or any(result.get(key) != value for key, value in binding.items())):
            return {**unknown, 'error_code': 'approval_result_unverified'}
        return {'state': 'approval_pressed', 'action_attempted': True, **binding}

    async def stop(self, receipt_file, prompt_file=None, *, model=None):
        if not self._check_helper():
            return _result(submitted=None, error_code='helper_integrity_failed')
        if prompt_file is None:
            return _result(submitted=None, error_code='stop_identity_unavailable')
        try:
            receipt, prompt, rid, prompt_hash = self._approval_context(receipt_file, prompt_file, model=model)
        except Exception:
            return _result(submitted=None, error_code='invalid_receipt')
        result, error = await self._invoke('stop', '--receipt', str(receipt), '--prompt-file', str(prompt),
                                           '--timeout', str(self.policy.helper_timeout_seconds))
        if error:
            return _result(submitted=None, receipt_id=rid, error_code=self._safe_approval_error(error, 'stop_unverified'))
        if (isinstance(result, dict) and result.get('ok') is True
                and result.get('state') == 'task_stopped_verified'
                and result.get('task_stopped_verified') is True
                and result.get('identity_verified') is True
                and result.get('receipt_id') == rid
                and result.get('prompt_sha256') == prompt_hash):
            return _result(submitted=True, stop_verified=True, receipt_id=rid)
        return _result(submitted=None, receipt_id=rid, error_code='stop_unverified')
