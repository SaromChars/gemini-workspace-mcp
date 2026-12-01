import hashlib
import json
import shutil
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from gemini_workspace_mcp.native_helper import NativeHelper


@pytest.fixture
def helper(tmp_path):
    private = tmp_path / 'private'; private.mkdir(mode=0o700)
    exe = tmp_path / 'binary'; shutil.copyfile('/bin/ls', exe); exe.chmod(0o700)
    policy = SimpleNamespace(helper_path=exe, helper_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                             helper_timeout_seconds=2, private_dir=private, default_model='Neon')
    prompt = private / 'prompt'; prompt.write_text('generated content'); prompt.chmod(0o600)
    return NativeHelper(policy), prompt, private / 'receipt', exe


def prepared(prompt, model='Neon'):
    return dict(ok=True, state='prepared', receipt_id='abc-123', submitted=False, mode='Task', model=model,
                conversation_context='fresh_task_no_chips_observed', prompt_sha256=hashlib.sha256(prompt.read_bytes()).hexdigest(),
                prompt_length=len(prompt.read_bytes()), pid=123)


@pytest.mark.asyncio
async def test_prepare_new_first_send_and_bound_observe(helper):
    adapter, prompt, receipt, exe = helper
    record = prepared(prompt)
    async def invoke(*args):
        if args[0] == 'new': return {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}, None
        if args[0] == 'prepare':
            receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
            return record, None
        if args[0] == 'send': return dict(ok=True, state='submission_observed', submitted=True, running=True,
                                           evidence='stop_control_and_empty_composer', prompt_sha256=record['prompt_sha256'], pid=123), None
        if args[0] == 'observe': return dict(ok=True, state='task_stopped_verified', task_stopped_verified=True,
                            identity_verified=True, receipt_id=record['receipt_id'], prompt_sha256=record['prompt_sha256'],
                            message_binding='latest_unique_user_message', completion_observed=True), None
    adapter._invoke = AsyncMock(side_effect=invoke)
    result = await adapter.prepare(prompt, receipt)
    assert result['preparation_verified'] and result['receipt_id'] == 'abc-123'
    assert [call.args[0] for call in adapter._invoke.await_args_list] == ['new', 'prepare']
    assert (await adapter.send(prompt, receipt))['submitted'] is True
    assert (await adapter.status(receipt, prompt))['stop_verified'] is True
    assert (await adapter.stop(receipt))['stop_verified'] is False
    assert (await adapter.status(receipt))['stop_verified'] is False


@pytest.mark.asyncio
async def test_no_prepare_after_failed_or_chat_new(helper):
    adapter, prompt, receipt, _ = helper
    for response in [({'ok': True, 'state': 'new_draft_observed', 'mode': 'Chat'}, None), (None, 'failed')]:
        adapter._invoke = AsyncMock(return_value=response)
        assert not (await adapter.prepare(prompt, receipt))['preparation_verified']
        assert adapter._invoke.await_count == 1
        assert not receipt.exists()


@pytest.mark.asyncio
async def test_integrity_status_and_unknown_send(helper):
    adapter, prompt, receipt, exe = helper
    record = prepared(prompt); receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
    adapter._invoke = AsyncMock(return_value=(None, 'helper_timeout_or_invalid_output'))
    assert (await adapter.send(prompt, receipt))['submitted'] is None
    assert not (await adapter.status(receipt, prompt))['stop_verified']
    exe.write_bytes(exe.read_bytes() + b'x')
    assert (await adapter.stop(receipt))['error_code'] == 'helper_integrity_failed'
    assert not adapter._check_helper()


@pytest.mark.asyncio
async def test_status_requires_full_binding_and_private_paths(helper):
    adapter, prompt, receipt, _ = helper
    record = prepared(prompt); receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
    adapter._invoke = AsyncMock(return_value=({'ok': True, 'state': 'task_stopped_verified', 'task_stopped_verified': True,
                                                'receipt_id': record['receipt_id'], 'prompt_sha256': record['prompt_sha256'],
                                                'message_binding': 'latest_unique_user_message', 'completion_observed': True}, None))
    assert not (await adapter.status(receipt, prompt))['stop_verified']
    outside = prompt.parent.parent / 'outside'; outside.write_text('x'); outside.chmod(0o600)
    assert (await adapter.prepare(outside, prompt.parent / 'new'))['error_code'] == 'invalid_private_path'


def stopped_evidence(record):
    return {'ok': True, 'state': 'task_stopped_verified', 'task_stopped_verified': True,
            'identity_verified': True, 'receipt_id': record['receipt_id'],
            'prompt_sha256': record['prompt_sha256'],
            'message_binding': 'latest_unique_user_message', 'completion_observed': True}


@pytest.mark.asyncio
async def test_prepare_and_send_use_task_model(helper):
    adapter, prompt, receipt, _ = helper
    record = prepared(prompt, model='Hydrogen')
    async def invoke(*args):
        if args[0] == 'new':
            return {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}, None
        assert args == ('prepare', '--prompt-file', str(prompt), '--model', 'Hydrogen',
                        '--receipt', str(receipt), '--timeout', '2')
        receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
        return record, None
    adapter._invoke = AsyncMock(side_effect=invoke)
    assert (await adapter.prepare(prompt, receipt, model='Hydrogen'))['preparation_verified'] is True
    sent = {'ok': True, 'state': 'submission_observed', 'submitted': True, 'running': True,
            'evidence': 'stop_control_and_empty_composer',
            'prompt_sha256': record['prompt_sha256'], 'pid': 123}
    adapter._invoke = AsyncMock(return_value=(sent, None))
    assert (await adapter.send(prompt, receipt, model='Hydrogen'))['submitted'] is True
    assert (await adapter.send(prompt, receipt, model='Carbon'))['error_code'] == 'invalid_receipt'
    assert adapter._invoke.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(('stdout_model', 'receipt_model'), [('Hydrogen', 'Neon'), ('Neon', 'Hydrogen')])
async def test_prepare_rejects_receipt_model_mismatch(helper, stdout_model, receipt_model):
    adapter, prompt, receipt, _ = helper
    record = prepared(prompt, model=receipt_model)
    async def invoke(*args):
        if args[0] == 'new':
            return {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}, None
        receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
        return {**record, 'model': stdout_model}, None
    adapter._invoke = AsyncMock(side_effect=invoke)
    result = await adapter.prepare(prompt, receipt, model='Hydrogen')
    assert result['preparation_verified'] is False and result['error_code'] == 'prepare_receipt_unverified'
    adapter._invoke = AsyncMock()
    assert (await adapter.prepare(prompt, receipt, model='Gemini'))['error_code'] == 'invalid_model'
    adapter._invoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_status_stop_and_default_model_binding(helper):
    adapter, prompt, receipt, _ = helper
    record = prepared(prompt, model='Carbon')
    record['receipt_id'] = '11111111-1111-4111-8111-111111111111'
    receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
    adapter._invoke = AsyncMock()
    assert (await adapter.status(receipt, prompt, model='Hydrogen'))['error_code'] == 'invalid_receipt'
    assert (await adapter.stop(receipt, prompt, model='Hydrogen'))['error_code'] == 'invalid_receipt'
    adapter._invoke.assert_not_awaited()
    adapter._invoke = AsyncMock(return_value=(stopped_evidence(record), None))
    assert (await adapter.status(receipt, prompt, model='Carbon'))['stop_verified'] is True
    assert (await adapter.stop(receipt, prompt, model='Carbon'))['stop_verified'] is True
    # An omitted model resolves to policy.default_model, never an earlier task model.
    adapter._invoke = AsyncMock()
    assert (await adapter.status(receipt, prompt))['error_code'] == 'invalid_receipt'
    adapter._invoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_prepare_propagates_model_unavailable_and_available_models(helper):
    adapter, prompt, receipt, _ = helper
    async def invoke(*args):
        if args[0] == 'new':
            return {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}, None
        return {
            'ok': False, 'state': 'blocked', 'ui_mutation_possible': True, 'submitted': False,
            'error': {'code': 'model_unavailable', 'detail': 'unavailable'},
            'available_models': ['Hydrogen', 'Neon', 'Bogus', 'Hydrogen'],
        }, 'model_unavailable'
    adapter._invoke = AsyncMock(side_effect=invoke)
    result = await adapter.prepare(prompt, receipt, model='Carbon')
    assert result['preparation_verified'] is False
    assert result['error_code'] == 'model_unavailable'
    assert result['available_models'] == ['Hydrogen', 'Neon']
