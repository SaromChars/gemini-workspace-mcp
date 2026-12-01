"""Approval orchestration uses private synthetic cards, never native UI or models."""
import asyncio
import hashlib
import json
import os
import stat
import time
from pathlib import Path

import pytest

from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store
from .test_host_control import FakePolicy
from .test_host_stdio import ProtocolFakeNative
from .test_persistent import no_secret



TEST_INSTALLATION_ID = '0123456789abcdef0123456789abcdef'


def install_test_identity(store, private, *, installation_id=TEST_INSTALLATION_ID):
    """Synthetic provenance data; only hashes the actual installed worker module."""
    from gemini_workspace_mcp import persistent
    private = Path(private)
    canonical_tool = 'gwmcp_' + installation_id + '_write'
    config = store.directory / 'installation-tool.json'
    config.write_text(json.dumps({'version': 1, 'installation_id': installation_id, 'canonical_tool': canonical_tool}))
    config.chmod(0o600)
    fixtures = store.directory.parent / 'identity-fixtures'
    fixtures.mkdir(mode=0o700, exist_ok=True)
    registry, imported, extra_module = (fixtures / name for name in ('registry.db', 'import.json', 'extra-worker.py'))
    for path, content in ((registry, 'synthetic registry'), (imported, '{}'), (extra_module, '# synthetic additional guarded module')):
        path.write_text(content)
        path.chmod(0o600)
    def present(role, path):
        path = path.resolve()
        return {'role': role, 'path': str(path), 'state': 'present',
                'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    guards = [present('worker_config', config), present('worker_module', Path(persistent.__file__)),
              present('worker_module', extra_module), present('native_registry', registry),
              {'role': 'native_registry_wal', 'path': str(registry.with_name('registry.db-wal').resolve()),
               'state': 'absent', 'sha256': None}, present('import_config', imported)]
    issued = time.time()
    data = {'version': 1, 'provenance_basis': 'randomized_installation_tool', 'server_observed': False,
            'installation_id': installation_id, 'canonical_tool': canonical_tool,
            'observed_label': 'Synthetic approval card ' + installation_id + ' Write',
            'app_pid': 123, 'app_version': '1.150.3.1601', 'issued_at_unix': issued,
            'expires_at_unix': issued + 600, 'catalog_complete': False, 'guards': guards}
    path = private / 'identity-attestation.json'
    path.write_text(json.dumps(data, sort_keys=True))
    path.chmod(0o600)
    return {'data': data, 'path': path, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'config': config, 'canonical_tool': canonical_tool, 'extra_module': extra_module,
            'registry': registry, 'import_config': imported}


def bind_test_identity(policy, store, identity):
    policy.control_dir = store.directory
    policy.native_approval_attestation = identity['path']
    policy.native_approval_attestation_sha256 = identity['sha256']


def create_rule(path='result.json'):
    return {'root': 'work', 'path': path, 'operation': 'create', 'expected_sha256': None}


class ApprovalFakeNative(ProtocolFakeNative):
    """Implements the file contract, not core parsing or any native AX action."""
    def __init__(self, identity=None):
        self.identity = identity
        self.cards = [{'path': 'result.json', 'content': '{"sum":17}\n'}]
        self.card_index = 0
        self.consume_on_approve = False
        self.inspect_calls = 0
        self.approve_calls = 0
        self.pressed = 0
        self.inspect_gate = None
        self.approve_gate = None
        self.after_snapshot = None
        self.snapshot_changes = {}
        self.encoded_transform = None
        self.argument_changes = {}
        self.approve_error = None
        self.snapshots = []
        self.authorizations = []
        self.models = []
        self.no_pending = False

    async def prepare(self, prompt_file, receipt_file, *, model):
        evidence = await super().prepare(prompt_file, receipt_file, model=model)
        prompt_bytes = Path(prompt_file).read_bytes()
        record = {'ok': True, 'state': 'prepared', 'submitted': False, 'mode': 'Task',
                  'model': model, 'pid': 123, 'version': '1.150.3.1601',
                  'conversation_context': 'fresh_task_no_chips_observed',
                  'receipt_id': self._id(receipt_file),
                  'prompt_sha256': hashlib.sha256(prompt_bytes).hexdigest(),
                  'prompt_length': len(prompt_bytes)}
        Path(receipt_file).write_text(json.dumps(record))
        Path(receipt_file).chmod(0o600)
        return evidence

    async def inspect_approval(self, receipt_file, prompt_file, output_file, *, model):
        self.inspect_calls += 1
        self.models.append(('inspect_approval', model))
        if self.inspect_gate is not None:
            await self.inspect_gate.wait()
        if self.identity is None:
            return {'state': 'pending_unverified', 'identity_verified': False, 'error_code': 'attestation_required'}
        parent = Path(receipt_file).parent
        credential = json.loads((parent / 'capability.json').read_text())
        prompt_sha = hashlib.sha256(Path(prompt_file).read_bytes()).hexdigest()
        metadata = {'ok': True, 'identity_verified': True, 'receipt_id': self._id(receipt_file),
                    'prompt_sha256': prompt_sha, 'attestation_sha256': self.identity['sha256']}
        if self.no_pending or self.card_index >= len(self.cards):
            return {**metadata, 'state': 'no_pending'}
        card = self.cards[self.card_index]
        arguments = {'capability': credential['capability'], 'content': card['content'],
                     'expected_sha256': card.get('expected_sha256'), 'path': card['path'],
                     'root': 'work', 'task_id': credential['task_id'], **self.argument_changes}
        raw_details = (f"Capability: {arguments['capability']}\nContent: {arguments['content']}\n\n"
                       f"Expected Sha256: {arguments['expected_sha256'] if arguments['expected_sha256'] is not None else '<null>'}\n"
                       f"Path: {arguments['path']}\nRoot: {arguments['root']}\nTask Id: {arguments['task_id']}")
        card_sha = hashlib.sha256(('fake complete card\n' + raw_details).encode()).hexdigest()
        snapshot = {'version': 2, 'state': 'pending', 'identity_verified': True,
                    'receipt_id': metadata['receipt_id'], 'prompt_sha256': prompt_sha,
                    'message_binding': 'latest_unique_user_message', 'server_observed': False,
                    'provenance_basis': 'randomized_installation_tool',
                    'canonical_tool': self.identity['canonical_tool'],
                    'observed_label': self.identity['data']['observed_label'],
                    'attestation_sha256': self.identity['sha256'],
                    'card_sha256': card_sha, 'raw_details': raw_details, **self.snapshot_changes}
        encoded = json.dumps(snapshot, ensure_ascii=True).encode()
        if self.encoded_transform is not None:
            encoded = self.encoded_transform(encoded)
        fd = os.open(output_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        self.snapshots.append(Path(output_file))
        if self.after_snapshot is not None:
            self.after_snapshot()
        return {**metadata, 'state': 'pending', 'card_sha256': card_sha,
                'snapshot_sha256': hashlib.sha256(encoded).hexdigest()}

    async def approve(self, receipt_file, prompt_file, approval_file, *, model):
        self.approve_calls += 1
        self.models.append(('approve', model))
        path = Path(approval_file)
        self.authorizations.append(path)
        authorization = json.loads(path.read_text())
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert authorization['version'] == 2
        assert len(authorization) == 11
        assert authorization['attestation_sha256'] == self.identity['sha256']
        assert authorization['decision'] == 'allow_once'
        assert authorization['expires_at_unix'] - authorization['issued_at_unix'] <= 5
        if self.approve_gate is not None:
            await self.approve_gate.wait()
        if self.approve_error is not None:
            raise self.approve_error
        if not path.exists() or authorization['expires_at_unix'] <= time.time():
            return {'ok': False, 'error_code': 'authorization_unavailable'}
        self.pressed += 1
        if self.consume_on_approve:
            self.card_index += 1
        return {'ok': True, 'state': 'approval_pressed', 'action_attempted': True,
                'receipt_id': authorization['receipt_id'], 'prompt_sha256': authorization['prompt_sha256'],
                'card_sha256': authorization['card_sha256'], 'approval_id': authorization['approval_id'],
                'attestation_sha256': authorization['attestation_sha256']}


class Harness:
    def __init__(self, base):
        self.store = Store(base / 'control')
        self.policy = FakePolicy(base)
        self.policy.allow_native_write_approval = True
        self.policy.native_server_name = 'gemini-workspace'
        self.identity = install_test_identity(self.store, self.policy.private_dir)
        bind_test_identity(self.policy, self.store, self.identity)
        self.helper = ApprovalFakeNative(self.identity)
        self.controller = HostController(self.store, self.policy, self.helper)
        self.task_id = None
        self.token = None

    async def start(self, *, rules=None, mode='read_write', include_rules=True, model=None):
        parameters = {'request_key': 'create-one', 'contract': 'Create the explicitly permitted artifacts and report.',
                      'roots': {'work': str(self.policy.root)}, 'mode': mode, 'ttl_seconds': 300, 'origin_id': 'approval-origin'}
        if model is not None:
            parameters['model'] = model
        if include_rules:
            parameters['native_write_rules'] = [create_rule()] if rules is None else rules
        job = self.controller.create(**parameters)
        self.task_id = job['task_id']
        credential = json.loads((self.policy.private_dir / self.task_id / 'capability.json').read_text())
        self.token = credential['capability']
        await self.controller.submit(self.task_id, 'send-one')
        return job

    def public(self, result):
        if self.token:
            no_secret(result, [self.token])
        approval = result['native_approval']
        assert set(approval) == {'status', 'reason', 'attempt_count'}
        assert approval['status'] in {'disabled', 'waiting', 'no_card', 'approved', 'blocked', 'unknown'}
        return approval


@pytest.fixture
def harness(tmp_path):
    return Harness(tmp_path)


async def test_approval_defaults_disabled_and_wait_never_inspects(harness):
    await harness.start(include_rules=False)
    approval = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert approval['status'] == 'disabled' and approval['attempt_count'] == 0
    await harness.controller.wait(harness.task_id, timeout_seconds=0.01)
    harness.controller.status(harness.task_id)
    harness.controller.result(harness.task_id)
    assert harness.helper.inspect_calls == harness.helper.approve_calls == 0


@pytest.mark.parametrize('policy_enabled,mode', [(False, 'read_write'), (True, 'read_only')])
def test_native_rules_require_explicit_policy_and_write_mode(harness, policy_enabled, mode):
    harness.policy.allow_native_write_approval = policy_enabled
    with pytest.raises(Fault):
        harness.controller.create('key', 'Create result.', {'work': str(harness.policy.root)}, mode, 300,
                                  'origin', native_write_rules=[create_rule()])


@pytest.mark.parametrize('bad_rule', [
    {'root': 'work', 'path': '../escape', 'operation': 'create', 'expected_sha256': None},
    {'root': 'work', 'path': 'result.json', 'operation': 'create', 'expected_sha256': 'a' * 64},
    {'root': 'work', 'path': 'result.json', 'operation': 'update', 'expected_sha256': None},
    {'root': 'work', 'path': 'result.json', 'operation': 'create', 'expected_sha256': None, 'unknown': True},
])
def test_invalid_write_rules_refused_before_task_creation(harness, bad_rule):
    with pytest.raises(Fault):
        harness.controller.create('key', 'Create result.', {'work': str(harness.policy.root)}, 'read_write', 300,
                                  'origin', native_write_rules=[bad_rule])
    assert not any(path.is_dir() for path in harness.policy.private_dir.iterdir())


async def test_one_attempt_per_card_and_rule_without_writing_from_controller(harness):
    await harness.start()
    first = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert first['status'] == 'approved' and first['attempt_count'] == 1
    assert harness.helper.approve_calls == harness.helper.pressed == 1
    assert not (harness.policy.root / 'result.json').exists()
    harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    harness.helper.cards[0]['content'] = 'different complete card for the same rule'
    harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert harness.helper.approve_calls == 1
    assert all(not path.exists() for path in harness.helper.authorizations)


@pytest.mark.parametrize('mismatch', ['capability', 'task', 'service', 'tool', 'root', 'path', 'receipt', 'prompt'])
async def test_mismatched_card_never_gets_an_authorization(harness, mismatch):
    await harness.start()
    if mismatch == 'capability':
        harness.helper.argument_changes = {'capability': 'gwmcp_' + 'Z' * 43}
    elif mismatch == 'task':
        harness.helper.argument_changes = {'task_id': 'wrong-task'}
    elif mismatch == 'service':
        harness.helper.snapshot_changes = {'server_observed': True}
    elif mismatch == 'tool':
        harness.helper.snapshot_changes = {'canonical_tool': 'workspace_write'}
    elif mismatch == 'root':
        harness.helper.argument_changes = {'root': 'another-root'}
    elif mismatch == 'path':
        harness.helper.argument_changes = {'path': '../outside'}
    elif mismatch == 'receipt':
        harness.helper.snapshot_changes = {'receipt_id': 'wrong-receipt'}
    else:
        harness.helper.snapshot_changes = {'prompt_sha256': '0' * 64}
    approval = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert approval['status'] == 'blocked' and approval['attempt_count'] == 0
    assert harness.helper.approve_calls == 0


async def test_verified_no_card_is_not_a_write_approval(harness):
    await harness.start()
    harness.helper.no_pending = True
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'no_card' and result['attempt_count'] == 0
    assert harness.helper.approve_calls == 0 and not harness.helper.snapshots


async def test_revoke_between_capture_and_approve_blocks_press(harness):
    await harness.start()
    harness.helper.after_snapshot = lambda: harness.store.revoke(harness.task_id)
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] in ('blocked', 'unknown') and result['attempt_count'] == 0
    assert harness.helper.approve_calls == 0


async def test_update_checks_pre_authorized_digest_and_current_file(harness):
    original = b'original result\n'
    path = harness.policy.root / 'result.json'
    path.write_bytes(original)
    checksum = hashlib.sha256(original).hexdigest()
    rule = {'root': 'work', 'path': 'result.json', 'operation': 'update', 'expected_sha256': checksum}
    await harness.start(rules=[rule])
    harness.helper.cards[0]['expected_sha256'] = checksum
    harness.helper.after_snapshot = lambda: path.write_text('changed after capture')
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'blocked' and harness.helper.approve_calls == 0
    assert path.read_text() == 'changed after capture'


async def test_concurrent_advance_never_inspects_or_approves_twice(harness):
    await harness.start()
    harness.helper.inspect_gate = asyncio.Event()
    first = asyncio.create_task(harness.controller.advance(harness.task_id, timeout_seconds=1))
    await asyncio.sleep(0.02)
    try:
        await harness.controller.advance(harness.task_id, timeout_seconds=0.1)
    except Fault:
        pass
    assert harness.helper.inspect_calls == 1 and harness.helper.approve_calls == 0
    harness.helper.inspect_gate.set()
    harness.public(await first)
    assert harness.helper.approve_calls == 1


async def test_unknown_approval_is_durable_and_never_repeated(harness):
    await harness.start()
    harness.helper.approve_error = TimeoutError('synthetic uncertain native action')
    first = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.05))
    assert first['status'] == 'unknown' and first['attempt_count'] == 1
    harness.controller = HostController(Store(harness.store.directory), harness.policy, harness.helper)
    harness.helper.approve_error = None
    again = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert again['status'] == 'unknown' and again['attempt_count'] == 1
    assert harness.helper.approve_calls == 1
    assert all(not path.exists() for path in harness.helper.authorizations)


async def test_restart_after_cancelled_inspect_can_continue_without_resend(harness):
    await harness.start()
    harness.helper.inspect_gate = asyncio.Event()
    advancing = asyncio.create_task(harness.controller.advance(harness.task_id, timeout_seconds=1))
    await asyncio.sleep(0.02)
    advancing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await advancing
    harness.controller = HostController(Store(harness.store.directory), harness.policy, harness.helper)
    assert harness.controller.status(harness.task_id)['slot_held']
    harness.helper.inspect_gate.set()
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'approved' and result['attempt_count'] == 1
    attempts = harness.policy.private_dir / harness.task_id / 'native-receipt.attempts'
    assert attempts.read_text() == '1'


async def test_cancelled_approval_removes_auth_and_is_not_retried_after_restart(harness):
    await harness.start()
    harness.helper.approve_gate = asyncio.Event()
    advancing = asyncio.create_task(harness.controller.advance(harness.task_id, timeout_seconds=1))
    for _ in range(50):
        if harness.helper.authorizations:
            break
        await asyncio.sleep(0.005)
    assert harness.helper.approve_calls == 1
    advancing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await advancing
    assert all(not path.exists() for path in harness.helper.authorizations)
    harness.controller = HostController(Store(harness.store.directory), harness.policy, harness.helper)
    harness.helper.approve_gate.set()
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'unknown' and result['attempt_count'] == 1
    assert harness.helper.approve_calls == 1


async def test_two_create_cards_require_two_advance_calls(harness):
    harness.helper.cards = [{'path': 'result.json', 'content': '{"sum":17}\n'},
                            {'path': 'summary.txt', 'content': 'Sum: 17\n'}]
    harness.helper.consume_on_approve = True
    await harness.start(rules=[create_rule(), create_rule('summary.txt')])
    first = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert first['status'] == 'approved' and first['attempt_count'] == 1 and harness.helper.approve_calls == 1
    second = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert second['status'] == 'approved' and second['attempt_count'] == 2 and harness.helper.approve_calls == 2
    assert not list(harness.policy.root.iterdir())


async def test_advance_total_timeout_is_bounded(harness):
    await harness.start()
    harness.helper.inspect_gate = asyncio.Event()
    started = time.monotonic()
    result = await harness.controller.advance(harness.task_id, timeout_seconds=0.05)
    assert time.monotonic() - started < 0.5
    assert harness.public(result)['attempt_count'] == 0
    assert harness.helper.approve_calls == 0


@pytest.mark.parametrize('corruption', ['unknown_field', 'duplicate_key', 'content_label'])
async def test_unknown_duplicate_or_ambiguous_snapshot_never_approves(harness, corruption):
    await harness.start()
    if corruption == 'unknown_field':
        harness.helper.snapshot_changes = {'extra_field': 'not permitted'}
    elif corruption == 'duplicate_key':
        harness.helper.encoded_transform = lambda raw: raw[:-1] + b',"version":2}'
    else:
        harness.helper.cards[0]['content'] = 'text\nPath: ambiguous nested label'
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'blocked' and result['attempt_count'] == 0
    assert harness.helper.approve_calls == 0


@pytest.mark.parametrize('withdrawal', ['cancel', 'accept'])
async def test_host_withdrawal_removes_live_approval_authorization(harness, withdrawal):
    await harness.start()
    event = harness.store.report(harness.task_id, harness.task_id, 'blocked-1', 'blocked',
                                 '2026-12-01T00:00:00Z', 'Awaiting host decision')
    harness.helper.approve_gate = asyncio.Event()
    advancing = asyncio.create_task(harness.controller.advance(harness.task_id, timeout_seconds=1))
    for _ in range(50):
        if harness.helper.authorizations:
            break
        await asyncio.sleep(0.005)
    assert harness.helper.approve_calls == 1
    if withdrawal == 'cancel':
        withdrawn = await harness.controller.cancel(harness.task_id)
    else:
        withdrawn = harness.controller.accept(harness.task_id, event['cursor'], {'stop_requested': True}, revoke=True)
    assert withdrawn['revoked']
    assert all(not path.exists() for path in harness.helper.authorizations)
    harness.helper.approve_gate.set()
    result = harness.public(await advancing)
    assert result['status'] == 'unknown' and result['attempt_count'] == 1
    assert harness.helper.pressed == 0


async def test_alias_config_bound_in_task_and_prompt_never_offers_generic_write(harness):
    job = await harness.start()
    task = harness.controller.status(harness.task_id)
    assert task['auto_write_tool'] == harness.identity['canonical_tool']
    assert task['installation_config_sha256'] == hashlib.sha256(harness.identity['config'].read_bytes()).hexdigest()
    prompt = (harness.policy.private_dir / harness.task_id / 'prompt.txt').read_text()
    alias = harness.identity['canonical_tool']
    if (f'- {alias}(task_id, capability,' not in prompt or 'workspace_write(task_id' in prompt
            or f'call only {alias}.' not in prompt or 'do not call the legacy tool' not in prompt):
        pytest.fail('Automatic approval prompt did not exclusively bind the installation alias', pytrace=False)
    no_secret(job, [harness.token])


async def test_alias_diagnostic_without_attestation_never_reserves_attempt(harness):
    del harness.policy.native_approval_attestation
    del harness.policy.native_approval_attestation_sha256
    harness.helper.identity = None
    await harness.start()
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'blocked' and result['attempt_count'] == 0
    assert harness.helper.approve_calls == 0


@pytest.mark.parametrize('guard', ['worker_config', 'worker_module', 'native_registry', 'native_registry_wal', 'import_config'])
async def test_changed_provenance_guard_blocks_before_attempt(harness, guard):
    await harness.start()
    if guard == 'worker_config':
        harness.identity['config'].write_text(harness.identity['config'].read_text() + '\n')
    elif guard == 'worker_module':
        harness.identity['extra_module'].write_text('# changed synthetic module')
    elif guard == 'native_registry':
        harness.identity['registry'].write_text('changed registry')
    elif guard == 'native_registry_wal':
        harness.identity['registry'].with_name('registry.db-wal').write_text('new WAL')
    else:
        harness.identity['import_config'].write_text('{"changed":true}')
    if guard == 'worker_config':
        with pytest.raises(Fault) as error:
            await harness.controller.advance(harness.task_id, timeout_seconds=0.1)
        assert error.value.code == 'approval_alias_changed'
        result = harness.public(harness.controller.status(harness.task_id))
    else:
        result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
        assert result['status'] == 'blocked'
    assert result['attempt_count'] == 0
    assert harness.helper.inspect_calls == harness.helper.approve_calls == 0


async def test_guard_changed_after_snapshot_is_rechecked_before_approval(harness):
    await harness.start()
    harness.helper.after_snapshot = lambda: harness.identity['registry'].write_text('changed after inspection')
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'blocked' and result['attempt_count'] == 0
    assert harness.helper.approve_calls == 0


@pytest.mark.parametrize('snapshot_change', [
    {'canonical_tool': 'workspace_write'},
    {'canonical_tool': 'gwmcp_' + 'f' * 32 + '_write'},
    {'observed_label': 'Gemini Workspace · Workspace Write'},
    {'attestation_sha256': '0' * 64},
    {'provenance_basis': 'server_observed'},
])
async def test_old_generic_or_unbound_installation_identity_is_never_approved(harness, snapshot_change):
    await harness.start()
    harness.helper.snapshot_changes = snapshot_change
    result = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert result['status'] == 'blocked' and result['attempt_count'] == 0
    assert harness.helper.approve_calls == 0


@pytest.mark.parametrize('model', ['Hydrogen', 'Carbon'])
async def test_non_default_model_flows_through_approval(harness, model):
    await harness.start(model=model)
    approval = harness.public(await harness.controller.advance(harness.task_id, timeout_seconds=0.1))
    assert approval['status'] == 'approved' and approval['attempt_count'] == 1
    assert harness.helper.models == [('inspect_approval', model), ('approve', model)]
    public = harness.controller.status(harness.task_id)
    assert public['model'] == model and public['effort'] is None


async def test_legacy_rule_row_retry_keeps_frozen_neon_identity(harness):
    from gemini_workspace_mcp.approval_policy import validate_rules
    from gemini_workspace_mcp.installation_tool import load_installation_tool
    from gemini_workspace_mcp.store import canonical
    roots, mode, ttl, origin = {'work': str(harness.policy.root)}, 'read_write', 300, 'approval-origin'
    contract = 'Create the explicitly permitted artifacts and report.'
    rules = validate_rules(harness.policy, roots, mode, [create_rule()])
    installation = load_installation_tool(harness.store)
    parameters = {'request_key': 'create-one', 'contract': contract, 'roots': roots, 'mode': mode,
                  'ttl_seconds': ttl, 'origin_id': origin, 'native_write_rules': [create_rule()]}
    job = harness.controller.create(**parameters)
    legacy_digest = hashlib.sha256(canonical(
        [contract, roots, mode, ttl, origin, rules, installation['canonical_tool'], installation['sha256']]
    ).encode()).hexdigest()
    with harness.store.connect() as db:
        row = db.execute('SELECT config FROM host_jobs WHERE task_id=?', (job['task_id'],)).fetchone()
        config = json.loads(row['config'])
        config.pop('model')
        config.pop('effort')
        db.execute('UPDATE host_jobs SET config=?,request_digest=? WHERE task_id=?',
                   (canonical(config), legacy_digest, job['task_id']))
    restored = HostController(Store(harness.store.directory), harness.policy, harness.helper)
    retried = restored.create(**parameters, model='Neon')
    assert retried['task_id'] == job['task_id']
    assert retried['model'] == 'Neon' and retried['effort'] is None
    with pytest.raises(Fault) as caught:
        restored.create(**parameters, model='Hydrogen')
    assert caught.value.code == 'request_conflict'
