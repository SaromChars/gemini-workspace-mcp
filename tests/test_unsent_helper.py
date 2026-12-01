"""Unsent recovery metadata, with subprocess/UI doubles only."""
import asyncio
import hashlib
import json
import shutil
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from gemini_workspace_mcp.native_helper import NativeHelper


SECRET = 'gwmcp_' + 'A' * 43
PRIVATE_BODY = 'private body from an unrelated draft'
TASK_ID = 'host-' + '1' * 32


@pytest.fixture
def setup(tmp_path):
    private = tmp_path / 'private'
    private.mkdir(mode=0o700)
    exe = tmp_path / 'binary'
    shutil.copyfile('/bin/ls', exe)
    exe.chmod(0o700)
    policy = SimpleNamespace(helper_path=exe, helper_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                             helper_timeout_seconds=2, private_dir=private, default_model='Neon')
    prompt = private / 'prompt.txt'
    prompt.write_text('Task ' + TASK_ID + '\nPrivate authorization ' + SECRET + '\n' + PRIVATE_BODY)
    prompt.chmod(0o600)
    return SimpleNamespace(adapter=NativeHelper(policy), prompt=prompt, receipt=private / 'receipt.json',
                           exe=exe, policy=policy)


def no_leak(result):
    encoded = json.dumps(result)
    assert SECRET not in encoded and PRIVATE_BODY not in encoded
    assert 'detail' not in encoded and 'raw_stdout' not in encoded


def blocked(code='accessibility_permission_required', **changes):
    result = dict(ok=False, state='blocked', ui_mutation_possible=False, submitted=False,
                  stage='new_validate_current_draft', error={'code': code, 'detail': PRIVATE_BODY + SECRET})
    result.update(changes)
    return result


def observed(setup, *, draft=False):
    return dict(ok=True, state='unsent_task_draft_present' if draft else 'unsent_context_empty',
                task_id=TASK_ID, prompt_sha256=hashlib.sha256(setup.prompt.read_bytes()).hexdigest(),
                prompt_length=len(setup.prompt.read_bytes()), context_verified=True,
                task_draft_present=draft, cleanup_verified=not draft, running=False, pid=123,
                version='1.150.3.1601', observation_basis='fresh_task_no_chips_two_snapshots')


def fake_process(monkeypatch, payload, *, returncode=2, raw=None):
    class Process:
        stdout = SimpleNamespace(read=AsyncMock(return_value=raw if raw is not None else json.dumps(payload).encode()))
        async def wait(self):
            return self.returncode
    process = Process()
    process.returncode = returncode
    launch = AsyncMock(return_value=process)
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', launch)
    return launch


@pytest.mark.parametrize('returncode', [0, 2])
async def test_invoke_preserves_safe_typed_failure_only(setup, monkeypatch, returncode):
    payload = blocked()
    payload.update(raw_stdout=PRIVATE_BODY, prompt=SECRET, extra={'secret': SECRET})
    fake_process(monkeypatch, payload, returncode=returncode)
    result, error = await setup.adapter._invoke('new', '--timeout', '2')
    assert error == 'accessibility_permission_required'
    assert result == dict(code=error, stage='new_validate_current_draft', ok=False,
                          state='blocked', ui_mutation_possible=False, submitted=False)
    no_leak(result)


@pytest.mark.parametrize('changes', [
    {'error': {'code': SECRET}}, {'error': {'code': 'bad\ncode'}}, {'error': {'code': 'x' * 65}},
    {'stage': SECRET}, {'stage': 'path/to/private'}, {'state': PRIVATE_BODY},
    {'ok': 0, 'submitted': 0, 'ui_mutation_possible': 0},
])
async def test_invoke_drops_unsafe_or_untyped_failure_fields(setup, monkeypatch, changes):
    fake_process(monkeypatch, blocked(**changes))
    result, error = await setup.adapter._invoke('new')
    if 'error' in changes:
        assert error == 'helper_failed'
    for key in ('stage', 'state', 'ok', 'submitted', 'ui_mutation_possible'):
        if key in changes:
            assert key not in result
    no_leak(result)


@pytest.mark.parametrize('raw', [b'not json', b'{"ok":false,"ok":false}', b'[]', b'\xff'])
async def test_malformed_failure_cannot_prove_no_effect(setup, monkeypatch, raw):
    fake_process(monkeypatch, {}, raw=raw)
    result = await setup.adapter.prepare(setup.prompt, setup.receipt)
    assert result['preparation_no_effect'] is False and result['ui_mutation_possible'] is True
    assert result['phase'] == 'prepare_new'
    no_leak(result)


@pytest.mark.parametrize('failure', ['path', 'integrity', 'unavailable'])
async def test_local_preflight_proves_no_effect_and_no_send(setup, monkeypatch, failure):
    launch = AsyncMock(side_effect=OSError(PRIVATE_BODY))
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', launch)
    if failure == 'path':
        setup.prompt.chmod(0o644)
    elif failure == 'integrity':
        setup.exe.write_bytes(setup.exe.read_bytes() + b'changed')
    result = await setup.adapter.prepare(setup.prompt, setup.receipt)
    assert result['preparation_no_effect'] is True
    assert result['ui_mutation_possible'] is False
    assert result['submitted'] is False and result['unsent_verified'] is True
    assert result['send_attempted'] is False and result['phase'] == result['native_phase'] == 'prepare_preflight'
    assert launch.await_count == (1 if failure == 'unavailable' else 0)
    no_leak(result)


async def test_early_accessibility_failure_has_actionable_code_and_no_effect(setup, monkeypatch):
    launch = fake_process(monkeypatch, blocked())
    result = await setup.adapter.prepare(setup.prompt, setup.receipt)
    assert result['error_code'] == 'accessibility_permission_required'
    assert result['helper_stage'] == 'new_validate_current_draft'
    assert result['phase'] == 'prepare_new' and result['preparation_no_effect'] is True
    assert result['ui_mutation_possible'] is False and launch.await_count == 1
    assert launch.await_args.args[1] == 'new'
    no_leak(result)


@pytest.mark.parametrize('changes', [
    {'ok': True}, {'state': 'navigation_unknown'}, {'ui_mutation_possible': True},
    {'submitted': None}, {'submitted': True}, {'submitted': 0},
])
async def test_new_incomplete_or_unknown_failure_never_claims_no_effect(setup, monkeypatch, changes):
    fake_process(monkeypatch, blocked(**changes))
    result = await setup.adapter.prepare(setup.prompt, setup.receipt)
    assert result['preparation_no_effect'] is False and result['ui_mutation_possible'] is True
    assert result['send_attempted'] is False


@pytest.mark.parametrize('outcome', ['typed_error', 'timeout', 'invalid_receipt'])
async def test_after_new_success_prepare_failure_always_preserves_possible_draft(setup, outcome):
    async def invoke(*args):
        if args[0] == 'new':
            return {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}, None
        assert args[0] == 'prepare'
        if outcome == 'typed_error':
            return blocked(), 'accessibility_permission_required'
        if outcome == 'timeout':
            return None, 'helper_timeout_or_invalid_output'
        return {'ok': True, 'state': 'prepared'}, None
    setup.adapter._invoke = AsyncMock(side_effect=invoke)
    result = await setup.adapter.prepare(setup.prompt, setup.receipt)
    assert result['phase'] == 'prepare' and result['preparation_no_effect'] is False
    assert result['ui_mutation_possible'] is True and result['unsent_verified'] is True
    assert result['send_attempted'] is False and result['submitted'] is False
    assert [call.args[0] for call in setup.adapter._invoke.await_args_list] == ['new', 'prepare']
    no_leak(result)


async def test_prepared_typed_evidence_and_exact_prompt_binding(setup):
    record = dict(ok=True, state='prepared', receipt_id='abc-123', submitted=False, mode='Task', model='Neon',
                  conversation_context='fresh_task_no_chips_observed', prompt_sha256=hashlib.sha256(setup.prompt.read_bytes()).hexdigest(),
                  prompt_length=len(setup.prompt.read_bytes()), pid=123)
    async def invoke(*args):
        if args[0] == 'new':
            return {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}, None
        setup.receipt.write_text(json.dumps(record))
        setup.receipt.chmod(0o600)
        return record, None
    setup.adapter._invoke = AsyncMock(side_effect=invoke)
    result = await setup.adapter.prepare(setup.prompt, setup.receipt)
    assert result['preparation_verified'] is True and result['phase'] == 'prepared'
    assert result['preparation_no_effect'] is False and result['ui_mutation_possible'] is True
    assert result['unsent_verified'] is True and result['send_attempted'] is False


@pytest.mark.parametrize('after_new', [False, True])
async def test_prepare_timeout_kills_child_and_remains_conservative(setup, monkeypatch, after_new):
    class Process:
        returncode = None
        killed = False
        def __init__(self): self.stdout = self
        async def read(self, size): await asyncio.sleep(10)
        async def wait(self): return self.returncode
        def kill(self): self.killed = True; self.returncode = -9
    process = Process()
    spawn = AsyncMock(return_value=process)
    if after_new:
        new = SimpleNamespace(returncode=0, stdout=SimpleNamespace(read=AsyncMock(return_value=json.dumps(
            {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}).encode())), wait=AsyncMock(return_value=0))
        spawn.side_effect = [new, process]
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', spawn)
    setup.policy.helper_timeout_seconds = .01
    result = await setup.adapter.prepare(setup.prompt, setup.receipt)
    assert process.killed and result['preparation_no_effect'] is False
    assert result['ui_mutation_possible'] is True and result['error_code'] == 'helper_timeout_or_invalid_output'
    assert result['phase'] == ('prepare' if after_new else 'prepare_new')


@pytest.mark.parametrize('after_new', [False, True])
async def test_outer_cancel_kills_child_and_does_not_return_no_effect(setup, monkeypatch, after_new):
    entered = asyncio.Event()
    class Process:
        returncode = None
        killed = False
        def __init__(self): self.stdout = self
        async def read(self, size): entered.set(); await asyncio.sleep(10)
        async def wait(self): return self.returncode
        def kill(self): self.killed = True; self.returncode = -9
    process = Process()
    spawn = AsyncMock(return_value=process)
    if after_new:
        new = SimpleNamespace(returncode=0, stdout=SimpleNamespace(read=AsyncMock(return_value=json.dumps(
            {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}).encode())), wait=AsyncMock(return_value=0))
        spawn.side_effect = [new, process]
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', spawn)
    task = asyncio.create_task(setup.adapter.prepare(setup.prompt, setup.receipt))
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert process.killed and spawn.await_count == (2 if after_new else 1)


@pytest.mark.parametrize('draft', [False, True])
async def test_inspect_unsent_fixed_argv_and_bound_metadata(setup, draft):
    setup.adapter._invoke = AsyncMock(return_value=(observed(setup, draft=draft), None))
    result = await setup.adapter.inspect_unsent(setup.prompt, TASK_ID)
    setup.adapter._invoke.assert_awaited_once_with('inspect-unsent', '--task-id', TASK_ID,
        '--prompt-file', str(setup.prompt), '--timeout', '2')
    assert result['unsent_context_verified'] is True
    assert result['unsent_draft_present'] is draft and result['cleanup_verified'] is not draft
    assert result['running'] is False and result['task_id'] == TASK_ID
    assert result['pid'] == 123 and result['version'] == '1.150.3.1601'
    assert result['error_code'] is None
    no_leak(result)


@pytest.mark.parametrize('field,value', [
    ('ok', False), ('state', 'blocked'), ('task_id', 'host-other'), ('prompt_sha256', 'b' * 64),
    ('prompt_length', 1), ('prompt_length', True), ('context_verified', 1),
    ('task_draft_present', True), ('cleanup_verified', False), ('cleanup_verified', 1),
    ('running', True), ('pid', True), ('pid', -1), ('version', 'unknown'),
    ('observation_basis', 'no_stop_button'), ('extra', PRIVATE_BODY), ('version', SECRET),
])
async def test_inspect_unsent_rejects_inexact_or_contradictory_evidence(setup, field, value):
    payload = observed(setup)
    payload[field] = value
    setup.adapter._invoke = AsyncMock(return_value=(payload, None))
    result = await setup.adapter.inspect_unsent(setup.prompt, TASK_ID)
    assert result['state'] == 'blocked' and result['unsent_context_verified'] is False
    assert result['unsent_draft_present'] is None and result['cleanup_verified'] is False
    assert result['error_code'] == 'unsent_context_unverified'
    no_leak(result)


@pytest.mark.parametrize('failure', ['private_mode', 'empty_prompt', 'different_task', 'partial_task', 'secret_id', 'integrity'])
async def test_inspect_unsent_local_guards_do_not_invoke_process(setup, monkeypatch, failure):
    task_id = TASK_ID
    if failure == 'private_mode': setup.prompt.chmod(0o644)
    elif failure == 'empty_prompt': setup.prompt.write_bytes(b'')
    elif failure == 'different_task': task_id = 'host-other'
    elif failure == 'partial_task': task_id = TASK_ID[:-1]
    elif failure == 'secret_id': task_id = SECRET
    else: setup.exe.write_bytes(setup.exe.read_bytes() + b'changed')
    spawn = AsyncMock()
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', spawn)
    result = await setup.adapter.inspect_unsent(setup.prompt, task_id)
    assert result['state'] == 'blocked' and result['cleanup_verified'] is False
    spawn.assert_not_awaited()
    no_leak(result)


async def test_unsupported_or_permission_blocked_inspection_preserves_diagnostic(setup, monkeypatch):
    fake_process(monkeypatch, blocked('invalid_command'))
    result = await setup.adapter.inspect_unsent(setup.prompt, TASK_ID)
    assert result['error_code'] == 'invalid_command' and result['cleanup_verified'] is False
    assert result['unsent_context_verified'] is False
    no_leak(result)


async def test_typed_send_failure_still_means_submission_unknown(setup, monkeypatch):
    record = dict(ok=True, state='prepared', receipt_id='abc-123', submitted=False, mode='Task', model='Neon',
                  conversation_context='fresh_task_no_chips_observed', prompt_sha256=hashlib.sha256(setup.prompt.read_bytes()).hexdigest(),
                  prompt_length=len(setup.prompt.read_bytes()), pid=123)
    setup.receipt.write_text(json.dumps(record))
    setup.receipt.chmod(0o600)
    fake_process(monkeypatch, blocked())
    result = await setup.adapter.send(setup.prompt, setup.receipt)
    assert result['submitted'] is None and result['error_code'] == 'accessibility_permission_required'
    assert 'preparation_no_effect' not in result
    no_leak(result)
