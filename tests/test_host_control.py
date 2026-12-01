"""Offline native-helper doubles validate orchestration, never real model execution."""
import asyncio
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store, canonical


class FakePolicy:
    def __init__(self, base):
        self.private_dir = base / 'private'
        self.private_dir.mkdir(mode=0o700)
        self.root = base / 'work'
        self.root.mkdir()
        self.identity = (self.root.stat().st_dev, self.root.stat().st_ino)
        self.origin_host = 'codex'
        self.max_queue = 8
        self.requests_per_minute = 100
        self.helper_timeout_seconds = 1
        self.allowed_models = ('Hydrogen', 'Neon', 'Carbon')
        self.default_model = 'Neon'
        self.model = 'Neon'

    def validate_request(self, roots, mode, ttl_seconds, origin_id):
        if mode not in ('read_only', 'read_write') or not 1 <= ttl_seconds <= 3600:
            raise Fault('policy_denied', 'invalid task policy')
        if (self.root.stat().st_dev, self.root.stat().st_ino) != self.identity:
            raise Fault('policy_denied', 'allowed root identity changed')
        result = {key: str(Path(value).resolve()) for key, value in roots.items()}
        if not result or any(Path(path) != self.root for path in result.values()):
            raise Fault('policy_denied', 'root outside policy')
        return result


class FakeHelper:
    def __init__(self):
        self.calls = []
        self.models = []
        self.prepare_gate = None
        self.send_gate = None
        self.prepare_result = None
        self.send_result = None
        self.status_result = None
        self.stop_result = None

    @staticmethod
    def evidence(receipt_file, **overrides):
        result = {'receipt_id': Path(receipt_file).parent.name + '-receipt', 'conversation_id': 'conversation-1',
                  'preparation_verified': False, 'submitted': None, 'running_verified': False,
                  'stop_verified': False, 'error_code': None}
        return {**result, **overrides}

    async def prepare(self, prompt_file, receipt_file, *, model):
        self.calls.append(('prepare', receipt_file))
        self.models.append(model)
        if self.prepare_gate is not None:
            await self.prepare_gate.wait()
        return self.prepare_result or self.evidence(receipt_file, preparation_verified=True, submitted=False)

    async def send(self, prompt_file, receipt_file, *, model):
        self.calls.append(('send', receipt_file))
        self.models.append(model)
        if self.send_gate is not None:
            await self.send_gate.wait()
        return self.send_result or self.evidence(receipt_file, submitted=True, running_verified=True)

    async def status(self, receipt_file, prompt_file=None, *, model):
        assert prompt_file is not None
        self.calls.append(('status', receipt_file))
        self.models.append(model)
        return self.status_result or self.evidence(receipt_file)

    async def stop(self, receipt_file, *, model):
        self.calls.append(('stop', receipt_file))
        self.models.append(model)
        return self.stop_result or self.evidence(receipt_file)


@pytest.fixture
def host(tmp_path):
    store = Store(tmp_path / 'control')
    policy = FakePolicy(tmp_path)
    helper = FakeHelper()
    controller = HostController(store, policy, helper)
    return controller, store, policy, helper


def create(host, key='create-1', **overrides):
    controller, _, policy, _ = host
    values = {'request_key': key, 'contract': 'Read the generated input and report.',
              'roots': {'work': str(policy.root)}, 'mode': 'read_write', 'ttl_seconds': 300, 'origin_id': 'host-origin'}
    values.update(overrides)
    return controller.create(**values)


def fault(call, code):
    with pytest.raises(Fault) as caught:
        call()
    assert caught.value.code == code


def test_create_private_artifacts_idempotency_and_conflicting_key(host):
    controller, store, policy, _ = host
    first = create(host)
    repeated = create(host)
    assert first['task_id'] == repeated['task_id'] and repeated['state'] == 'queued'
    assert len(list(policy.private_dir.iterdir())) == 1
    directory = policy.private_dir / first['task_id']
    assert {p.name for p in directory.iterdir()} == {'capability.json', 'contract.txt', 'prompt.txt'}
    assert (directory / 'prompt.txt').stat().st_mode & 0o777 == 0o600
    credential = json.loads((directory / 'capability.json').read_text())
    if credential['capability'] in json.dumps(first):
        pytest.fail('Controller returned a capability', pytrace=False)
    assert 'prompt_file' not in first and 'capability_file' not in first
    fault(lambda: create(host, contract='Different'), 'request_conflict')
    assert store.task(first['task_id'])['origin']['id'] == 'host-origin'


def test_concurrent_duplicate_create_only_issues_one_grant(host):
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: create(host), range(8)))
    assert len({result['task_id'] for result in results}) == 1
    controller, store, _, _ = host
    assert controller.status(results[0]['task_id'])['state'] == 'queued'
    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM grants').fetchone()[0] == 1


def test_queue_capacity_and_policy_refusal(host):
    _, _, policy, _ = host
    policy.max_queue = 1
    create(host)
    fault(lambda: create(host, 'overflow'), 'queue_full')
    fault(lambda: create(host, 'invalid', roots={'outside': '/'}), 'policy_denied')


async def test_fifo_single_slot_concurrent_submissions_and_idempotency(host):
    controller, _, policy, helper = host
    policy.max_concurrent_tasks = 1
    first, second = create(host), create(host, 'create-2')
    with pytest.raises(Fault) as out_of_order:
        await controller.submit(second['task_id'], 'send-2')
    assert out_of_order.value.code == 'queue_order'
    helper.prepare_gate = asyncio.Event()
    submitting = asyncio.create_task(controller.submit(first['task_id'], 'send-1'))
    await asyncio.sleep(0.02)
    duplicate = await controller.submit(first['task_id'], 'send-1')
    assert duplicate['state'] == 'preparing' and duplicate['slot_held']
    with pytest.raises(Fault) as occupied:
        await controller.submit(second['task_id'], 'send-2')
    assert occupied.value.code == 'native_busy'
    helper.prepare_gate.set()
    running = await submitting
    assert running['state'] == 'running'
    assert (await controller.submit(first['task_id'], 'send-1'))['state'] == 'running'
    with pytest.raises(Fault) as resend:
        await controller.submit(first['task_id'], 'different-send-key')
    assert resend.value.code == 'already_submitted'
    assert [call[0] for call in helper.calls].count('send') == 1


async def test_unknown_send_never_retries_and_blocks_next_task(host):
    controller, _, policy, helper = host
    policy.max_concurrent_tasks = 1
    first, second = create(host), create(host, 'create-2')
    helper.send_result = {'submitted': None, 'error_code': 'send_unknown'}
    unknown = await controller.submit(first['task_id'], 'send-1')
    assert unknown['state'] == 'submission_unknown' and unknown['slot_held']
    await controller.submit(first['task_id'], 'send-1')
    with pytest.raises(Fault):
        await controller.submit(second['task_id'], 'send-2')
    assert [call[0] for call in helper.calls].count('send') == 1


async def test_unverified_prepare_false_is_not_proof_of_native_cleanup(host):
    controller, _, _, helper = host
    task = create(host)['task_id']
    helper.prepare_result = {'preparation_verified': False, 'submitted': False, 'error_code': 'draft_identity_unknown'}
    result = await controller.submit(task, 'submit-1')
    assert result['state'] == 'recovery_required' and result['slot_held'] and result['cleanup_pending']
    assert [call[0] for call in helper.calls] == ['prepare']


async def test_send_timeout_and_cancelled_request_remain_unknown(host):
    controller, _, policy, helper = host
    task = create(host)['task_id']
    policy.helper_timeout_seconds = 0.03
    helper.send_gate = asyncio.Event()
    result = await controller.submit(task, 'submit-1')
    assert result['state'] == 'submission_unknown' and result['slot_held']
    assert result['error_code'] == 'helper_timeout'


async def test_cancelled_submit_request_does_not_release_slot(host):
    controller, _, _, helper = host
    task = create(host)['task_id']
    helper.send_gate = asyncio.Event()
    operation = asyncio.create_task(controller.submit(task, 'submit-1'))
    await asyncio.sleep(0.03)
    operation.cancel()
    with pytest.raises(asyncio.CancelledError):
        await operation
    state = controller.status(task)
    assert state['state'] == 'submission_unknown' and state['slot_held']


async def test_restart_recovers_without_resending_and_requires_bound_stop(host):
    controller, store, policy, helper = host
    task = create(host)['task_id']
    running = await controller.submit(task, 'submit-1')
    restored = HostController(Store(store.directory), policy, helper)
    state = restored.status(task)
    assert state['state'] == 'recovery_required' and state['slot_held']
    await restored.submit(task, 'submit-1')
    assert [call[0] for call in helper.calls].count('send') == 1
    helper.status_result = {'stop_verified': True, 'receipt_id': 'wrong', 'conversation_id': running['conversation_id']}
    assert (await restored.reconcile(task))['slot_held']
    helper.status_result = {'stop_verified': True, 'receipt_id': running['receipt_id'], 'conversation_id': 'wrong'}
    assert (await restored.reconcile(task))['slot_held']
    helper.status_result = {'stop_verified': True, 'receipt_id': running['receipt_id'], 'conversation_id': running['conversation_id']}
    stopped = await restored.reconcile(task)
    assert stopped['state'] == 'stopped' and not stopped['slot_held'] and not stopped['cleanup_pending']
    assert stopped['shared_resources_retained'] and not stopped['temporary_native_permissions_created']


async def test_accept_revoke_releases_native_slot_on_terminal_event(host):
    controller, store, _, helper = host
    task = create(host)['task_id']
    running = await controller.submit(task, 'submit-1')
    event = store.report(task, task, 'done', 'completed', '2026-12-01T00:00:00+00:00', 'result')
    # Non-revoking accept preserves the slot.
    non_revoking = controller.accept(task, event['cursor'], {'verified': True}, revoke=False)
    assert non_revoking['host_received'] and not non_revoking['revoked'] and non_revoking['slot_held']
    assert non_revoking['state'] == 'running' and not non_revoking['agent_resumed']
    # Revoking accept on a terminal event releases the execution slot cleanly without requiring AX foreground stop.
    accepted = controller.accept(task, event['cursor'], {'verified': True}, revoke=True)
    assert accepted['host_received'] and accepted['revoked'] and not accepted['slot_held']
    assert accepted['state'] == 'stopped' and not accepted['cleanup_pending'] and not accepted['agent_resumed']
    repeated = controller.accept(task, event['cursor'], {'verified': True})
    assert repeated['receipt_sha256'] == accepted['receipt_sha256']
    fault(lambda: controller.accept(task, event['cursor'], {'verified': False}), 'receipt_conflict')
    assert controller.result(task)['events'][0]['delivery_status'] == 'host_received'
    cancelled = await controller.cancel(task)
    assert cancelled['revoked'] and not cancelled['slot_held']


async def test_rate_limit_does_not_block_cancel_or_result(host):
    controller, store, policy, helper = host
    policy.requests_per_minute = 2
    task = create(host)['task_id']
    await controller.submit(task, 'submit-1')
    fault(lambda: create(host, 'limited'), 'rate_limited')
    event = store.report(task, task, 'blocked', 'blocked', '2026-12-01T00:00:00+00:00', 'need input')
    assert controller.result(task)['events'][0]['cursor'] == event['cursor']
    cancelled = await controller.cancel(task)
    assert cancelled['revoked'] and cancelled['slot_held']
    assert helper.calls[-1][0] == 'stop'


async def test_cancel_queued_task_revokes_without_native_calls(host):
    controller, store, _, helper = host
    task = create(host)['task_id']
    cancelled = await controller.cancel(task)
    assert cancelled['state'] == 'cancelled' and cancelled['revoked'] and not cancelled['slot_held']
    assert not helper.calls
    assert store.task(task, active=False)['revoked']


async def test_cancel_during_prepare_prevents_send(host):
    controller, _, _, helper = host
    task = create(host)['task_id']
    helper.prepare_gate = asyncio.Event()
    operation = asyncio.create_task(controller.submit(task, 'submit-1'))
    await asyncio.sleep(0.02)
    assert (await controller.cancel(task))['revoked']
    helper.prepare_gate.set()
    finished = await operation
    assert finished['state'] == 'recovery_required' and finished['slot_held']
    assert finished['native_phase'] == 'prepared_unsent' and finished['revoked']
    assert [call[0] for call in helper.calls] == ['prepare']


async def test_expiry_revokes_active_task_but_preserves_slot(host, monkeypatch):
    controller, store, _, helper = host
    task = create(host)['task_id']
    await controller.submit(task, 'submit-1')
    monkeypatch.setattr('gemini_workspace_mcp.host_control.now', lambda: '9999-01-01T00:00:00+00:00')
    state = await controller.reconcile(task)
    assert state['expired'] and state['revoked'] and state['slot_held']
    assert store.task(task, active=False)['revoked']


def test_create_failure_is_durable_revoked_and_not_repeated(host, monkeypatch):
    controller, store, _, _ = host
    def fail(*args):
        raise OSError('injected prompt failure')
    monkeypatch.setattr('gemini_workspace_mcp.host_control.prepare_prompt', fail)
    failed = create(host)
    assert failed['state'] == 'creation_failed' and failed['revoked']
    assert create(host)['task_id'] == failed['task_id']
    assert store.task(failed['task_id'], active=False)['revoked']


async def test_host_wait_is_bounded_and_does_not_change_slot(host):
    controller, _, _, _ = host
    task = create(host)['task_id']
    result = await controller.wait(task, timeout_seconds=0.01)
    assert result['timed_out'] and not result['slot_held']
    with pytest.raises(Fault):
        await controller.wait(task, timeout_seconds=31)


def test_host_read_uses_registered_scope_and_digest(host):
    import hashlib
    controller, _, policy, _ = host
    task = create(host)['task_id']
    (policy.root / 'result.txt').write_text('first\nverified result\n')
    result = controller.read(task, 'work', 'result.txt', 2, 2)
    assert result['content'] == 'verified result\n'
    assert result['sha256'] == hashlib.sha256((policy.root / 'result.txt').read_bytes()).hexdigest()
    fault(lambda: controller.read(task, 'work', '../outside'), 'invalid_path')
    fault(lambda: controller.read(task, 'other', 'result.txt'), 'unknown_root')


def test_host_read_rejects_independently_registered_task(host):
    controller, store, policy, _ = host
    from datetime import datetime, timedelta, timezone
    store.register('legacy-only', {'work': str(policy.root)}, 'read_only',
                   (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(), 'codex', 'origin')
    fault(lambda: controller.read('legacy-only', 'work', 'result.txt'), 'unknown_host_task')


def test_host_read_rejects_revoke_expiry_and_policy_root_change(host, monkeypatch):
    controller, store, policy, _ = host
    task = create(host)['task_id']
    (policy.root / 'result.txt').write_text('artifact')
    original = policy.root.with_name('original-root')
    policy.root.rename(original)
    policy.root.mkdir()
    (policy.root / 'result.txt').write_text('replacement')
    fault(lambda: controller.read(task, 'work', 'result.txt'), 'policy_denied')
    (policy.root / 'result.txt').unlink()
    policy.root.rmdir()
    original.rename(policy.root)
    monkeypatch.setattr('gemini_workspace_mcp.store.now', lambda: '9999-01-01T00:00:00+00:00')
    fault(lambda: controller.read(task, 'work', 'result.txt'), 'expired')
    monkeypatch.undo()
    store.revoke(task)
    fault(lambda: controller.read(task, 'work', 'result.txt'), 'revoked')


async def test_stopped_keeps_grant_for_host_read_until_accept_revoke(host):
    controller, store, policy, helper = host
    task = create(host)['task_id']
    (policy.root / 'result.txt').write_text('verified result')
    running = await controller.submit(task, 'submit-1')
    event = store.report(task, task, 'complete', 'completed', '2026-12-01T00:00:00+00:00', 'done')
    helper.status_result = {'stop_verified': True, 'receipt_id': running['receipt_id'], 'conversation_id': running['conversation_id']}
    stopped = await controller.reconcile(task)
    assert stopped['state'] == 'stopped' and not stopped['slot_held'] and not stopped['revoked']
    assert controller.read(task, 'work', 'result.txt')['content'] == 'verified result'
    accepted = controller.accept(task, event['cursor'], 'artifact verified')
    assert accepted['host_received'] and accepted['revoked'] and not accepted['cleanup_pending']
    fault(lambda: controller.read(task, 'work', 'result.txt'), 'revoked')


def test_restart_revokes_late_grant_of_cancelled_unfinished_creation(host):
    controller, store, policy, helper = host
    task = create(host)['task_id']
    # Durable snapshot of cancel-before-grant followed by a crash before the
    # creator's final ownership check: grant exists, artifacts never committed.
    with store.connect() as db:
        db.execute("UPDATE host_jobs SET state='cancelled',artifacts_ready=0,cancel_requested=1 WHERE task_id=?", (task,))
        db.execute('UPDATE tasks SET revoked=0 WHERE task_id=?', (task,))
    restored = HostController(Store(store.directory), policy, helper)
    assert restored.status(task)['state'] == 'cancelled'
    assert store.task(task, active=False)['revoked']
    assert not helper.calls


async def test_earlier_incomplete_creation_blocks_fifo_admission(host):
    controller, store, _, helper = host
    first, second = create(host), create(host, 'create-2')
    with store.connect() as db:
        db.execute("UPDATE host_jobs SET state='creating',artifacts_ready=0 WHERE task_id=?", (first['task_id'],))
    with pytest.raises(Fault) as caught:
        await controller.submit(second['task_id'], 'submit-2')
    assert caught.value.code == 'queue_order'
    assert not helper.calls


async def test_contradictory_stop_evidence_never_releases_slot(host):
    controller, _, _, helper = host
    task = create(host)['task_id']
    running = await controller.submit(task, 'submit-1')
    helper.status_result = {'stop_verified': True, 'running_verified': True,
                            'receipt_id': running['receipt_id'], 'conversation_id': running['conversation_id']}
    result = await controller.reconcile(task)
    assert result['slot_held'] and result['state'] == 'recovery_required'
    assert result['error_code'] == 'invalid_helper_result'


CONTRACT = 'Read the generated input and report.'


def legacy(host, key='create-1', **overrides):
    """Rewrite a queued task into its v0.8.1 form: original digest, no model/effort."""
    controller, store, policy, _ = host
    values = {'contract': CONTRACT, 'roots': {'work': str(policy.root)}, 'mode': 'read_write',
              'ttl_seconds': 300, 'origin_id': 'host-origin'}
    values.update(overrides)
    job = create(host, key, **overrides)
    inputs = [values['contract'], values['roots'], values['mode'],
              values['ttl_seconds'], values['origin_id']]
    digest = hashlib.sha256(canonical(inputs).encode()).hexdigest()
    with store.connect() as db:
        row = db.execute('SELECT config FROM host_jobs WHERE task_id=?', (job['task_id'],)).fetchone()
        config = json.loads(row['config'])
        config.pop('model', None)
        config.pop('effort', None)
        db.execute('UPDATE host_jobs SET config=?,request_digest=? WHERE task_id=?',
                   (canonical(config), digest, job['task_id']))
    return job['task_id']


def retry(controller, policy, key='create-1', **overrides):
    values = {'contract': CONTRACT, 'roots': {'work': str(policy.root)}, 'mode': 'read_write',
              'ttl_seconds': 300, 'origin_id': 'host-origin'}
    values.update(overrides)
    return controller.create(**{'request_key': key, **values})


def test_public_and_persisted_model_selection(host):
    controller, store, policy, _ = host
    job = create(host, model='Hydrogen')
    assert job['model'] == 'Hydrogen' and job['effort'] is None
    with store.connect() as db:
        config = json.loads(db.execute('SELECT config FROM host_jobs WHERE task_id=?',
                                       (job['task_id'],)).fetchone()['config'])
    assert config['model'] == 'Hydrogen' and config['effort'] is None
    assert create(host, 'default-1')['model'] == 'Neon'
    policy.default_model = 'Carbon'
    assert create(host, 'default-2')['model'] == 'Carbon'


@pytest.mark.parametrize('model', ['Carbon', 'Gemini', 5, ['Hydrogen'], True])
def test_disallowed_model_rejected_before_side_effects(host, model):
    controller, store, policy, helper = host
    policy.allowed_models = ('Hydrogen', 'Neon')
    fault(lambda: create(host, model=model), 'invalid_input')
    assert list(policy.private_dir.iterdir()) == []
    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM host_jobs').fetchone()[0] == 0
        assert db.execute('SELECT COUNT(*) FROM grants').fetchone()[0] == 0
    assert helper.calls == []


@pytest.mark.parametrize('effort,code', [('low', 'effort_unsupported'), ('  ', 'invalid_input'),
                                         ('', 'invalid_input'), (5, 'invalid_input'), (['low'], 'invalid_input')])
def test_effort_fails_closed_before_side_effects(host, effort, code):
    controller, store, policy, helper = host
    fault(lambda: create(host, effort=effort), code)
    assert list(policy.private_dir.iterdir()) == []
    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM host_jobs').fetchone()[0] == 0
        assert db.execute('SELECT COUNT(*) FROM grants').fetchone()[0] == 0
    assert helper.calls == []


async def test_run_task_rejects_effort_before_any_native_call(host):
    controller, _, policy, helper = host
    with pytest.raises(Fault) as caught:
        await controller.run_task('run-effort', CONTRACT, {'work': str(policy.root)},
                                  'read_write', 300, 'origin', effort='high')
    assert caught.value.code == 'effort_unsupported'
    assert helper.calls == [] and list(policy.private_dir.iterdir()) == []


def test_v2_digest_binds_resolved_model_and_effort(host):
    controller, _, policy, _ = host
    hydrogen = create(host, model='Hydrogen')
    assert create(host, model='Hydrogen')['task_id'] == hydrogen['task_id']
    implicit = create(host, 'implicit-1')
    assert create(host, 'implicit-1', model='Neon')['task_id'] == implicit['task_id']
    fault(lambda: create(host, model='Neon'), 'request_conflict')
    fault(lambda: create(host, model='Carbon'), 'request_conflict')


async def test_model_propagates_through_prepare_send_and_status(host):
    controller, _, policy, helper = host
    task = create(host, model='Hydrogen')['task_id']
    running = await controller.submit(task, 'submit-1')
    assert running['state'] == 'running' and running['model'] == 'Hydrogen' and running['effort'] is None
    assert helper.models == ['Hydrogen', 'Hydrogen']
    helper.status_result = {'stop_verified': True, 'receipt_id': running['receipt_id'],
                            'conversation_id': running['conversation_id']}
    stopped = await controller.reconcile(task)
    assert stopped['state'] == 'stopped' and stopped['model'] == 'Hydrogen'
    assert helper.calls[-1][0] == 'status' and helper.models[-1] == 'Hydrogen'


async def test_stop_uses_task_model(host):
    controller, _, policy, helper = host
    task = create(host, model='Carbon')['task_id']
    running = await controller.submit(task, 'submit-1')
    helper.stop_result = {'stop_verified': True, 'receipt_id': running['receipt_id'],
                          'conversation_id': running['conversation_id']}
    cancelled = await controller.cancel(task)
    assert cancelled['state'] == 'cancelled' and cancelled['model'] == 'Carbon'
    assert helper.calls[-1][0] == 'stop' and helper.models[-1] == 'Carbon'


async def test_public_endpoints_expose_model_and_effort(host):
    controller, store, policy, _ = host
    task = create(host, model='Carbon')['task_id']
    running = await controller.submit(task, 'submit-1')
    event = store.report(task, task, 'done', 'completed', '2026-12-01T00:00:00+00:00', 'result')
    accepted = controller.accept(task, event['cursor'], {'verified': True})
    for output in (running, accepted, controller.status(task), controller.result(task)):
        assert output['model'] == 'Carbon' and output['effort'] is None


async def test_run_task_reports_model_and_effort(host):
    controller, _, policy, _ = host
    result = await controller.run_task('run-model', CONTRACT, {'work': str(policy.root)},
                                       'read_write', 300, 'origin', wait_seconds=0, model='Carbon')
    assert result['state'] == 'running' and result['model'] == 'Carbon' and result['effort'] is None


async def test_requeued_user_active_keeps_public_identity(host):
    controller, store, policy, helper = host
    task = create(host, model='Hydrogen')['task_id']
    helper.prepare_result = {'preparation_verified': False, 'preparation_no_effect': True,
                             'ui_mutation_possible': False, 'unsent_verified': True,
                             'send_attempted': False, 'submitted': False, 'native_phase': 'prepare_new',
                             'error_code': 'user_active'}
    with store.connect() as db:
        db.execute('UPDATE host_jobs SET dispatch_requested=1 WHERE task_id=?', (task,))
    requeued = await controller._submit_locked(task, 'submit-1', from_dispatcher=True)
    assert requeued['requeued_user_active'] is True and requeued['state'] == 'queued'
    assert requeued['model'] == 'Hydrogen' and requeued['effort'] is None


async def test_submit_revalidates_persisted_model_before_slot(host):
    controller, store, policy, helper = host
    task = create(host, model='Hydrogen')['task_id']
    policy.allowed_models = ('Neon',)
    policy.default_model = 'Neon'
    with pytest.raises(Fault) as caught:
        await controller.submit(task, 'submit-1')
    assert caught.value.code == 'policy_denied'
    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0] == 0
        assert db.execute('SELECT state FROM host_jobs WHERE task_id=?', (task,)).fetchone()['state'] == 'queued'
    assert helper.calls == []


async def test_submit_locked_revalidates_persisted_model_before_slot(host):
    controller, store, policy, helper = host
    task = create(host, model='Carbon')['task_id']
    policy.allowed_models = ('Neon',)
    with pytest.raises(Fault) as caught:
        await controller._submit_locked(task, 'submit-1')
    assert caught.value.code == 'policy_denied'
    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0] == 0
        assert db.execute('SELECT state FROM host_jobs WHERE task_id=?', (task,)).fetchone()['state'] == 'queued'
    assert helper.calls == []


def test_legacy_row_retry_keeps_frozen_neon_identity(host):
    controller, store, policy, helper = host
    task = legacy(host)
    policy.default_model = 'Hydrogen'
    restored = HostController(store, policy, helper)
    with store.connect() as db:
        stored = json.loads(db.execute('SELECT config FROM host_jobs WHERE task_id=?', (task,)).fetchone()['config'])
    assert stored['model'] == 'Neon' and 'effort' in stored and stored['effort'] is None
    observed = restored.status(task)
    assert observed['model'] == 'Neon' and observed['effort'] is None
    assert retry(restored, policy, model='Neon')['task_id'] == task
    for overrides in ({}, {'model': 'Hydrogen'}):
        with pytest.raises(Fault) as caught:
            retry(restored, policy, **overrides)
        assert caught.value.code == 'request_conflict'
    for effort_value, expected_code in (('low', 'effort_unsupported'), ('  ', 'invalid_input')):
        with pytest.raises(Fault) as caught:
            retry(restored, policy, model='Neon', effort=effort_value)
        assert caught.value.code == expected_code
    with store.connect() as db:
        after = json.loads(db.execute('SELECT config FROM host_jobs WHERE task_id=?', (task,)).fetchone()['config'])
    assert after == stored
    assert restored.status(task)['model'] == 'Neon'


async def test_legacy_row_runs_and_stops_as_neon_after_policy_change(host):
    controller, store, policy, helper = host
    task = legacy(host)
    policy.default_model = 'Hydrogen'
    restored = HostController(store, policy, helper)
    running = await restored.submit(task, 'submit-1')
    assert running['state'] == 'running' and running['model'] == 'Neon'
    assert helper.models == ['Neon', 'Neon']
    helper.stop_result = {'stop_verified': True, 'receipt_id': running['receipt_id'],
                          'conversation_id': running['conversation_id']}
    cancelled = await restored.cancel(task)
    assert cancelled['state'] == 'cancelled' and cancelled['model'] == 'Neon'
    assert helper.calls[-1][0] == 'stop' and helper.models[-1] == 'Neon'


async def test_removed_legacy_model_blocks_submit_but_keeps_observation(host):
    controller, store, policy, helper = host
    task = legacy(host)
    policy.allowed_models = ('Hydrogen',)
    policy.default_model = 'Hydrogen'
    restored = HostController(store, policy, helper)
    observed = restored.status(task)
    assert observed['state'] == 'queued' and observed['model'] == 'Neon' and observed['effort'] is None
    with pytest.raises(Fault) as caught:
        await restored.submit(task, 'submit-1')
    assert caught.value.code == 'policy_denied'
    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0] == 0
    assert helper.calls == []
    cancelled = await restored.cancel(task)
    assert cancelled['state'] == 'cancelled' and cancelled['revoked']
    assert cancelled['model'] == 'Neon' and cancelled['effort'] is None
    assert helper.calls == []


async def test_legacy_row_recovery_keeps_neon_when_removed(host):
    controller, store, policy, helper = host
    task = legacy(host)
    with store.connect() as db:
        db.execute("UPDATE host_jobs SET state='running',send_admitted=1,receipt_id=?,native_phase='send_admitted' "
                   "WHERE task_id=?", ('legacy-receipt', task))
        db.execute('INSERT INTO host_slot(task_id,acquired_at) VALUES(?,?)', (task, '2026-12-01T00:00:00+00:00'))
        db.execute('UPDATE tasks SET revoked=0 WHERE task_id=?', (task,))
    policy.allowed_models = ('Hydrogen',)
    policy.default_model = 'Hydrogen'
    restored = HostController(store, policy, helper)
    state = restored.status(task)
    assert state['state'] == 'recovery_required' and state['slot_held']
    assert state['model'] == 'Neon' and state['effort'] is None
    helper.status_result = {'stop_verified': True, 'receipt_id': 'legacy-receipt'}
    stopped = await restored.reconcile(task)
    assert stopped['state'] == 'stopped' and not stopped['slot_held']
    assert stopped['model'] == 'Neon' and stopped['effort'] is None
    assert helper.calls[-1][0] == 'status' and helper.models[-1] == 'Neon'


async def test_public_exposes_allowed_and_available_models(host):
    controller, store, policy, helper = host
    policy.allowed_models = ('Hydrogen', 'Neon')
    with pytest.raises(Fault) as caught:
        create(host, model='Carbon')
    assert caught.value.code == 'invalid_input'
    assert 'Hydrogen, Neon' in str(caught.value)

    created = create(host, model='Neon')
    assert created['allowed_models'] == ['Hydrogen', 'Neon']
    assert 'available_models' not in created

    async def unavailable(prompt_file, receipt_file, *, model):
        return {
            'preparation_verified': False, 'error_code': 'model_unavailable',
            'phase': 'prepare', 'native_phase': 'prepare',
            'preparation_no_effect': False, 'ui_mutation_possible': True,
            'unsent_verified': True, 'send_attempted': False, 'submitted': False,
            'available_models': ['Hydrogen'],
        }
    helper.prepare = unavailable
    failed = await controller.submit(created['task_id'], 'submit-1')
    assert failed['error_code'] == 'model_unavailable'
    assert failed['allowed_models'] == ['Hydrogen', 'Neon']
    assert failed['available_models'] == ['Hydrogen']
