"""Private-file and metadata checks, using doubles; no native UI or models."""
import asyncio
import hashlib
import json
import os
import shutil
import time
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from gemini_workspace_mcp.native_helper import NativeHelper
from gemini_workspace_mcp.store import Store
from .test_native_approval_control import install_test_identity, bind_test_identity


SECRET = 'gwmcp_' + 'A' * 43
CONTENT = 'generated private write body'


def dump(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    return path


@pytest.fixture
def setup(tmp_path):
    private = tmp_path / 'private'
    private.mkdir(mode=0o700)
    exe = tmp_path / 'binary'
    shutil.copyfile('/bin/ls', exe)
    exe.chmod(0o700)
    policy = SimpleNamespace(helper_path=exe, helper_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                             helper_timeout_seconds=2, private_dir=private, default_model='Neon')
    store = Store(tmp_path / 'control')
    identity = install_test_identity(store, private)
    bind_test_identity(policy, store, identity)
    prompt = private / 'prompt.txt'
    prompt.write_text('task prompt ' + SECRET)
    prompt.chmod(0o600)
    receipt = private / 'receipt.json'
    record = dict(ok=True, state='prepared', submitted=False, mode='Task', model='Neon', pid=123,
                  version='1.150.3.1601', conversation_context='fresh_task_no_chips_observed', receipt_id=str(uuid.uuid4()).upper(),
                  prompt_sha256=hashlib.sha256(prompt.read_bytes()).hexdigest(), prompt_length=prompt.stat().st_size)
    dump(receipt, record)
    snapshot = dict(version=2, state='pending', identity_verified=True, receipt_id=record['receipt_id'],
                    prompt_sha256=record['prompt_sha256'], message_binding='latest_unique_user_message',
                    server_observed=False, provenance_basis='randomized_installation_tool',
                    canonical_tool=identity['canonical_tool'], observed_label=identity['data']['observed_label'],
                    attestation_sha256=identity['sha256'], card_sha256='a' * 64,
                    raw_details=SECRET + '\n' + CONTENT)
    issued = time.time()
    authorization = dict(version=2, decision='allow_once', approval_id=str(uuid.uuid4()),
                         task_id='host-' + 'b' * 32, receipt_id=record['receipt_id'],
                         prompt_sha256=record['prompt_sha256'], card_sha256=snapshot['card_sha256'],
                         snapshot_sha256='c' * 64, issued_at_unix=issued, expires_at_unix=issued + 5,
                         attestation_sha256=identity['sha256'])
    return SimpleNamespace(adapter=NativeHelper(policy), prompt=prompt, receipt=receipt, record=record,
                           snapshot=snapshot, output=private / 'card.json', authorization=authorization,
                           approval_file=private / 'authorization.json', exe=exe, identity=identity, policy=policy)


def pending_stdout(setup):
    return dict(ok=True, state='pending', identity_verified=True, receipt_id=setup.record['receipt_id'],
                prompt_sha256=setup.record['prompt_sha256'], card_sha256=setup.snapshot['card_sha256'],
                snapshot_sha256=hashlib.sha256(setup.output.read_bytes()).hexdigest(),
                attestation_sha256=setup.identity['sha256'])


def approved_stdout(setup):
    return dict(ok=True, state='approval_pressed', action_attempted=True,
                **{key: setup.authorization[key] for key in ('receipt_id', 'prompt_sha256', 'card_sha256', 'approval_id', 'attestation_sha256')})


def no_leak(result):
    encoded = json.dumps(result)
    if SECRET in encoded or CONTENT in encoded or 'raw_details' in encoded or 'content' in encoded:
        pytest.fail('Private helper data escaped the metadata boundary', pytrace=False)


async def test_inspect_private_snapshot_fixed_argv_and_metadata_only(setup):
    async def invoke(*args):
        assert args == ('inspect-approval', '--receipt', str(setup.receipt), '--prompt-file', str(setup.prompt),
                        '--output', str(setup.output), '--attestation-file', str(setup.identity['path']),
                        '--attestation-sha256', setup.identity['sha256'], '--timeout', '2')
        dump(setup.output, setup.snapshot)
        return pending_stdout(setup), None
    setup.adapter._invoke = AsyncMock(side_effect=invoke)
    result = await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output)
    assert result['state'] == 'pending' and result['identity_verified'] is True
    assert result['card_sha256'] == setup.snapshot['card_sha256']
    no_leak(result)


@pytest.mark.parametrize('mutation', ['identity', 'receipt', 'prompt', 'snapshot_hash', 'card_hash', 'extra', 'secret', 'duplicate', 'attestation', 'legacy', 'generic'])
async def test_inspect_rejects_unbound_or_malformed_evidence(setup, mutation):
    async def invoke(*args):
        if mutation == 'legacy': setup.snapshot['version'] = 1
        if mutation == 'generic': setup.snapshot['canonical_tool'] = 'workspace_write'
        dump(setup.output, setup.snapshot)
        if mutation == 'duplicate':
            setup.output.write_text(setup.output.read_text()[:-1] + ', "state":"pending"}')
        result = pending_stdout(setup)
        if mutation == 'identity': result['identity_verified'] = False
        if mutation == 'receipt': result['receipt_id'] = str(uuid.uuid4())
        if mutation == 'prompt': result['prompt_sha256'] = 'd' * 64
        if mutation == 'snapshot_hash': result['snapshot_sha256'] = 'd' * 64
        if mutation == 'card_hash': result['card_sha256'] = 'd' * 64
        if mutation == 'attestation': result['attestation_sha256'] = 'd' * 64
        if mutation == 'extra': result['body'] = CONTENT
        if mutation == 'secret': result['receipt_id'] = SECRET
        return result, None
    setup.adapter._invoke = AsyncMock(side_effect=invoke)
    result = await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output)
    assert result['state'] == 'blocked' and result['identity_verified'] is False
    no_leak(result)


@pytest.mark.parametrize('unsafe', ['public', 'symlink', 'hardlink', 'oversize'])
async def test_inspect_rejects_unsafe_snapshot_file(setup, unsafe):
    async def invoke(*args):
        dump(setup.output, setup.snapshot)
        if unsafe == 'public': setup.output.chmod(0o644)
        if unsafe == 'hardlink': os.link(setup.output, setup.output.with_name('linked'))
        if unsafe == 'symlink':
            target = setup.output.with_name('original')
            setup.output.rename(target)
            setup.output.symlink_to(target)
        if unsafe == 'oversize':
            with setup.output.open('ab') as stream: stream.truncate(8 * 1024 * 1024 + 1)
        return pending_stdout(setup), None
    setup.adapter._invoke = AsyncMock(side_effect=invoke)
    result = await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output)
    assert result['state'] == 'blocked'
    no_leak(result)


async def test_inspect_supports_json_snapshot_larger_than_prompt_limit(setup):
    setup.snapshot['raw_details'] = 'x' * 140000
    async def invoke(*args):
        dump(setup.output, setup.snapshot)
        return pending_stdout(setup), None
    setup.adapter._invoke = AsyncMock(side_effect=invoke)
    assert (await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output))['state'] == 'pending'


async def test_no_pending_requires_identity_and_no_output_file(setup):
    response = dict(ok=True, state='no_pending', identity_verified=True,
                    receipt_id=setup.record['receipt_id'], prompt_sha256=setup.record['prompt_sha256'],
                    attestation_sha256=setup.identity['sha256'])
    setup.adapter._invoke = AsyncMock(return_value=(response, None))
    result = await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output)
    assert result['state'] == 'no_pending' and not setup.output.exists()
    async def leave_file(*args):
        dump(setup.output, {})
        return response, None
    setup.adapter._invoke = AsyncMock(side_effect=leave_file)
    assert (await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output))['state'] == 'blocked'


@pytest.mark.parametrize('broken', ['prompt', 'receipt', 'output_exists', 'integrity'])
async def test_inspect_preflight_refusal_never_invokes_helper(setup, broken):
    if broken == 'prompt': setup.prompt.write_text('changed')
    if broken == 'receipt': setup.receipt.chmod(0o644)
    if broken == 'output_exists': dump(setup.output, {})
    if broken == 'integrity': setup.exe.write_bytes(setup.exe.read_bytes() + b'x')
    setup.adapter._invoke = AsyncMock()
    result = await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output)
    assert result['state'] == 'blocked'
    setup.adapter._invoke.assert_not_awaited()
    no_leak(result)


async def test_approve_exact_bound_authorization_and_safe_success(setup):
    dump(setup.approval_file, setup.authorization)
    setup.adapter._invoke = AsyncMock(return_value=(approved_stdout(setup), None))
    result = await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file)
    assert result['state'] == 'approval_pressed' and result['action_attempted'] is True
    assert setup.adapter._invoke.await_args.args == (
        'approve', '--receipt', str(setup.receipt), '--prompt-file', str(setup.prompt),
        '--approval-file', str(setup.approval_file), '--attestation-file', str(setup.identity['path']),
        '--attestation-sha256', setup.identity['sha256'], '--timeout', '2')
    assert 'stop_verified' not in result and 'submitted' not in result
    no_leak(result)


@pytest.mark.parametrize('mutation', ['expired', 'future', 'long_lifetime', 'bool_time', 'nan', 'missing',
                                       'extra', 'receipt', 'prompt', 'decision', 'approval_id', 'secret', 'duplicate', 'attestation', 'legacy'])
async def test_authorization_preflight_refusals_never_press(setup, mutation):
    data = setup.authorization
    if mutation == 'expired': data.update(issued_at_unix=time.time() - 6, expires_at_unix=time.time() - 1)
    if mutation == 'future': data.update(issued_at_unix=time.time() + 10, expires_at_unix=time.time() + 12)
    if mutation == 'long_lifetime': data['expires_at_unix'] += 1
    if mutation == 'bool_time': data['issued_at_unix'] = True
    if mutation == 'nan': data['expires_at_unix'] = float('nan')
    if mutation == 'missing': del data['snapshot_sha256']
    if mutation == 'extra': data['content'] = CONTENT
    if mutation == 'receipt': data['receipt_id'] = str(uuid.uuid4())
    if mutation == 'prompt': data['prompt_sha256'] = 'f' * 64
    if mutation == 'decision': data['decision'] = 'allow_all'
    if mutation == 'attestation': data['attestation_sha256'] = 'd' * 64
    if mutation == 'legacy': data['version'] = 1
    if mutation == 'approval_id': data['approval_id'] = 'not-a-uuid'
    if mutation == 'secret': data['task_id'] = SECRET
    dump(setup.approval_file, data)
    if mutation == 'duplicate':
        setup.approval_file.write_text(setup.approval_file.read_text()[:-1] + ', "decision":"allow_once"}')
    setup.adapter._invoke = AsyncMock()
    result = await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file)
    assert result['state'] == 'blocked' and result['action_attempted'] is False
    setup.adapter._invoke.assert_not_awaited()
    no_leak(result)


@pytest.mark.parametrize('broken', ['public', 'symlink', 'deleted', 'integrity'])
async def test_approval_file_or_binary_changes_block_before_invocation(setup, broken):
    dump(setup.approval_file, setup.authorization)
    if broken == 'public': setup.approval_file.chmod(0o644)
    if broken == 'symlink':
        target = setup.approval_file.with_name('target')
        setup.approval_file.rename(target)
        setup.approval_file.symlink_to(target)
    if broken == 'deleted': setup.approval_file.unlink()
    if broken == 'integrity': setup.exe.write_bytes(setup.exe.read_bytes() + b'x')
    setup.adapter._invoke = AsyncMock()
    result = await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file)
    assert result['state'] == 'blocked' and result['action_attempted'] is False
    setup.adapter._invoke.assert_not_awaited()


@pytest.mark.parametrize('mutation', ['error', 'wrong_receipt', 'wrong_card', 'wrong_id', 'not_pressed', 'extra', 'secret', 'attestation'])
async def test_after_invocation_failures_remain_unknown_without_retry(setup, mutation):
    dump(setup.approval_file, setup.authorization)
    response = approved_stdout(setup)
    error = None
    if mutation == 'error': response, error = None, 'approval_unknown'
    if mutation == 'wrong_receipt': response['receipt_id'] = str(uuid.uuid4())
    if mutation == 'wrong_card': response['card_sha256'] = 'd' * 64
    if mutation == 'wrong_id': response['approval_id'] = str(uuid.uuid4())
    if mutation == 'attestation': response['attestation_sha256'] = 'd' * 64
    if mutation == 'not_pressed': response['action_attempted'] = False
    if mutation == 'extra': response['content'] = CONTENT
    if mutation == 'secret': response['approval_id'] = SECRET
    setup.adapter._invoke = AsyncMock(return_value=(response, error))
    result = await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file)
    assert result['state'] == 'unknown' and result['action_attempted'] is None
    assert setup.adapter._invoke.await_count == 1
    no_leak(result)


async def test_approve_timeout_kills_child_and_stays_unknown(setup, monkeypatch):
    dump(setup.approval_file, setup.authorization)
    class Process:
        returncode = None
        killed = False
        def __init__(self):
            self.stdout = self
        async def read(self, size):
            await asyncio.sleep(5)
        def kill(self):
            self.killed = True
            self.returncode = -9
        async def wait(self):
            return self.returncode
    process = Process()
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', AsyncMock(return_value=process))
    setup.adapter.policy.helper_timeout_seconds = .01
    result = await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file)
    assert result['state'] == 'unknown' and process.killed
    assert result['error_code'] == 'helper_timeout_or_invalid_output'


async def test_approve_outer_cancellation_kills_child_without_second_press(setup, monkeypatch):
    dump(setup.approval_file, setup.authorization)
    entered = asyncio.Event()
    class Process:
        returncode = None
        killed = False
        def __init__(self): self.stdout = self
        async def read(self, size):
            entered.set()
            await asyncio.sleep(5)
        def kill(self):
            self.killed = True
            self.returncode = -9
        async def wait(self): return self.returncode
    process = Process()
    launch = AsyncMock(return_value=process)
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', launch)
    call = asyncio.create_task(setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file))
    await asyncio.wait_for(entered.wait(), 1)
    call.cancel()
    with pytest.raises(asyncio.CancelledError): await call
    assert process.killed and launch.await_count == 1


async def test_raw_helper_stdout_duplicate_keys_rejected(setup, monkeypatch):
    dump(setup.approval_file, setup.authorization)
    raw = json.dumps(approved_stdout(setup))[:-1] + ', "state":"approval_pressed"}'
    class Process:
        returncode = 0
        stdout = SimpleNamespace(read=AsyncMock(return_value=raw.encode()))
        async def wait(self): return 0
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', AsyncMock(return_value=Process()))
    result = await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file)
    assert result['state'] == 'unknown'
    no_leak(result)


@pytest.mark.parametrize('guard', ['worker_config', 'worker_module', 'native_registry', 'native_registry_wal', 'import_config'])
async def test_changed_guard_refuses_inspect_and_approve_before_helper(setup, guard):
    dump(setup.approval_file, setup.authorization)
    if guard == 'worker_config':
        setup.identity['config'].write_text(setup.identity['config'].read_text() + '\n')
    elif guard == 'worker_module':
        setup.identity['extra_module'].write_text('# changed generated module')
    elif guard == 'native_registry':
        setup.identity['registry'].write_text('changed synthetic registry')
    elif guard == 'native_registry_wal':
        setup.identity['registry'].with_name('registry.db-wal').write_text('new generated WAL')
    else:
        setup.identity['import_config'].write_text('{"changed":true}')
    setup.adapter._invoke = AsyncMock()
    inspected = await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output)
    approved = await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file)
    assert inspected['state'] == approved['state'] == 'blocked'
    assert approved['action_attempted'] is False
    setup.adapter._invoke.assert_not_awaited()
    no_leak(inspected)
    no_leak(approved)


async def test_receipt_pid_must_match_attestation_before_helper(setup):
    setup.record['pid'] += 1
    dump(setup.receipt, setup.record)
    dump(setup.approval_file, setup.authorization)
    setup.adapter._invoke = AsyncMock()
    assert (await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output))['state'] == 'blocked'
    assert (await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file))['state'] == 'blocked'
    setup.adapter._invoke.assert_not_awaited()


async def test_task_model_bound_across_inspect_approve_and_stop(setup):
    setup.record['model'] = 'Hydrogen'
    dump(setup.receipt, setup.record)
    async def invoke(*args):
        if args[0] == 'inspect-approval':
            dump(setup.output, setup.snapshot)
            return pending_stdout(setup), None
        if args[0] == 'approve':
            return approved_stdout(setup), None
        if args[0] == 'stop':
            return {'ok': True, 'state': 'task_stopped_verified', 'task_stopped_verified': True,
                    'identity_verified': True, 'receipt_id': setup.record['receipt_id'],
                    'prompt_sha256': setup.record['prompt_sha256']}, None
        raise AssertionError(args)
    setup.adapter._invoke = AsyncMock(side_effect=invoke)
    dump(setup.approval_file, setup.authorization)
    assert (await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output,
                                                model='Hydrogen'))['state'] == 'pending'
    assert (await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file,
                                        model='Hydrogen'))['state'] == 'approval_pressed'
    assert (await setup.adapter.stop(setup.receipt, setup.prompt, model='Hydrogen'))['stop_verified'] is True
    setup.adapter._invoke.reset_mock()
    # A receipt bound to another task model never reaches the native helper.
    assert (await setup.adapter.inspect_approval(setup.receipt, setup.prompt, setup.output,
                                                 model='Neon'))['state'] == 'blocked'
    assert (await setup.adapter.approve(setup.receipt, setup.prompt, setup.approval_file,
                                        model='Neon'))['state'] == 'blocked'
    assert (await setup.adapter.stop(setup.receipt, setup.prompt, model='Neon'))['stop_verified'] is False
    setup.adapter._invoke.assert_not_awaited()
