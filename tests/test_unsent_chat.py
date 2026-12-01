"""Empty-Chat evidence is a narrow unsent-recovery basis, never send authority."""
from unittest.mock import AsyncMock

import pytest

from .test_persistent import no_secret
from .test_unsent_helper import PRIVATE_BODY, SECRET, TASK_ID, observed, setup
from .test_unsent_recovery import harness


CHAT_BASIS = 'fresh_chat_empty_two_snapshots'


async def test_adapter_accepts_only_fully_bound_empty_chat_metadata(setup):
    payload = {**observed(setup), 'observation_basis': CHAT_BASIS}
    setup.adapter._invoke = AsyncMock(return_value=(payload, None))
    result = await setup.adapter.inspect_unsent(setup.prompt, TASK_ID)
    setup.adapter._invoke.assert_awaited_once_with('inspect-unsent', '--task-id', TASK_ID,
        '--prompt-file', str(setup.prompt), '--timeout', '2')
    assert result['state'] == 'unsent_context_empty' and result['observation_basis'] == CHAT_BASIS
    assert result['unsent_context_verified'] is True and result['cleanup_verified'] is True
    assert result['unsent_draft_present'] is False and result['running'] is False
    assert result['task_id'] == TASK_ID and result['prompt_sha256'] == payload['prompt_sha256']
    assert result['prompt_length'] == payload['prompt_length'] and result['error_code'] is None
    no_secret(result, [SECRET, PRIVATE_BODY])


@pytest.mark.parametrize('mutation', ['draft', 'cleanup', 'context_type', 'running', 'basis',
                                      'task', 'prompt_hash', 'pid_type', 'extra_field', 'prompt_length'])
async def test_adapter_rejects_nonempty_or_inexact_chat_evidence(setup, mutation):
    payload = {**observed(setup), 'observation_basis': CHAT_BASIS}
    if mutation == 'draft':
        payload.update(state='unsent_task_draft_present', task_draft_present=True, cleanup_verified=False)
    elif mutation == 'cleanup': payload['cleanup_verified'] = False
    elif mutation == 'context_type': payload['context_verified'] = 1
    elif mutation == 'running': payload['running'] = True
    elif mutation == 'basis': payload['observation_basis'] = 'fresh_chat_unknown'
    elif mutation == 'task': payload['task_id'] = 'host-other'
    elif mutation == 'prompt_hash': payload['prompt_sha256'] = '0' * 64
    elif mutation == 'pid_type': payload['pid'] = True
    elif mutation == 'extra_field': payload['draft_body'] = PRIVATE_BODY
    else: payload['prompt_length'] += 1
    setup.adapter._invoke = AsyncMock(return_value=(payload, None))
    result = await setup.adapter.inspect_unsent(setup.prompt, TASK_ID)
    setup.adapter._invoke.assert_awaited_once()
    assert result['state'] == 'blocked' and result['unsent_context_verified'] is False
    assert result['unsent_draft_present'] is None and result['cleanup_verified'] is False
    assert result['error_code'] == 'unsent_context_unverified'
    no_secret(result, [SECRET, PRIVATE_BODY])


@pytest.mark.parametrize('draft', [False, True])
async def test_existing_task_basis_keeps_empty_and_draft_observation_semantics(setup, draft):
    setup.adapter._invoke = AsyncMock(return_value=(observed(setup, draft=draft), None))
    result = await setup.adapter.inspect_unsent(setup.prompt, TASK_ID)
    assert result['observation_basis'] == 'fresh_task_no_chips_two_snapshots'
    assert result['unsent_context_verified'] is True and result['unsent_draft_present'] is draft
    assert result['cleanup_verified'] is not draft and result['error_code'] is None
    no_secret(result, [SECRET, PRIVATE_BODY])


@pytest.mark.parametrize('revoked', [False, True])
async def test_empty_chat_recovers_unsent_task_without_report_or_resend(harness, revoked):
    task_id, original = await harness.failed_prepare()
    if revoked:
        harness.store.revoke(task_id)
    harness.helper.unsent_changes = {'observation_basis': CHAT_BASIS}
    result = harness.public(await harness.controller.reconcile(task_id))
    assert result['state'] == ('cancelled' if revoked else 'failed')
    assert result['revoked'] and not result['slot_held'] and not result['cleanup_pending']
    assert result['first_failure_code'] == original['first_failure_code'] and result['recovery_basis']
    assert result['reporting'] == {'event_count': 0, 'latest_cursor': 0, 'latest_kind': None, 'delivery_status': 'no_report'}
    await harness.controller.reconcile(task_id)
    repeated = await harness.controller.submit(task_id, 'submit-1')
    assert repeated['state'] == result['state']
    assert harness.calls('inspect_unsent') == 1 and harness.calls('send') == 0


async def test_legacy_revoked_unsent_task_uses_empty_chat_after_generated_restart(harness):
    task_id, _ = await harness.failed_prepare()
    harness.store.revoke(task_id)
    harness.make_legacy_snapshot(task_id)
    assert harness.controller.status(task_id)['send_admitted'] is None
    harness.helper.unsent_changes = {'observation_basis': CHAT_BASIS}
    result = harness.public(await harness.controller.reconcile(task_id))
    assert result['state'] == 'cancelled' and result['revoked'] and not result['slot_held']
    harness.restore()
    saved = harness.controller.status(task_id)
    assert saved['state'] == 'cancelled' and saved['recovery_basis'] == result['recovery_basis']
    assert harness.calls('send') == 0 and harness.calls('inspect_unsent') == 1


@pytest.mark.parametrize('condition', ['admitted', 'send_unknown', 'legacy_unknown'])
async def test_chat_basis_cannot_reclassify_admitted_or_unknown_send_as_unsent(harness, condition):
    if condition == 'send_unknown':
        task_id = harness.create()
        harness.helper.prepare_result = {'preparation_verified': True, 'submitted': False,
                                         'receipt_id': 'recorded-receipt', 'native_phase': 'prepared'}
        harness.helper.send_result = {'submitted': None, 'error_code': 'send_unknown'}
        submitted = await harness.controller.submit(task_id, 'submit-1')
        assert submitted['state'] == 'submission_unknown' and submitted['send_admitted'] is True
    else:
        task_id, _ = await harness.failed_prepare()
        if condition == 'admitted':
            with harness.store.connect() as db:
                db.execute("UPDATE host_jobs SET send_admitted=1,native_phase='send_admitted' WHERE task_id=?", (task_id,))
        else:
            harness.make_legacy_snapshot(task_id, state='submission_unknown')
    attempts = harness.calls('send')
    harness.helper.unsent_changes = {'observation_basis': CHAT_BASIS}
    harness.restore()
    result = harness.public(await harness.controller.reconcile(task_id))
    assert result['state'] == 'recovery_required' and result['slot_held']
    await harness.controller.submit(task_id, 'submit-1')
    assert harness.calls('inspect_unsent') == 0 and harness.calls('send') == attempts


async def test_controller_does_not_release_for_chat_draft_even_with_recognized_basis(harness):
    task_id, _ = await harness.failed_prepare()
    harness.helper.unsent_changes = {'observation_basis': CHAT_BASIS, 'state': 'unsent_task_draft_present',
                                     'unsent_draft_present': True, 'cleanup_verified': False}
    result = harness.public(await harness.controller.reconcile(task_id))
    assert result['state'] == 'recovery_required' and result['slot_held'] and not result['revoked']
    assert harness.calls('inspect_unsent') == 1 and harness.calls('send') == 0
