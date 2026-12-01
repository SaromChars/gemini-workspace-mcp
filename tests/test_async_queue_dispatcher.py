"""Tests for v0.8.0 async FIFO queue, background dispatcher, and user_active backoff."""
import asyncio
import json

import pytest

from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.host_policy import HostPolicy
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store

from .test_host_control import FakeHelper, FakePolicy, create
from .test_multi_session_concurrency import _write_policy_file


def test_policy_enable_background_dispatcher(tmp_path):
    pol_path, store = _write_policy_file(tmp_path)
    loaded = HostPolicy.load(pol_path, store)
    assert loaded.enable_background_dispatcher is True

    d2 = tmp_path / 'off'
    d2.mkdir()
    pol_off, store2 = _write_policy_file(d2, extra={'enable_background_dispatcher': False})
    assert HostPolicy.load(pol_off, store2).enable_background_dispatcher is False

    d3 = tmp_path / 'bad'
    d3.mkdir()
    pol_bad, store3 = _write_policy_file(d3, extra={'enable_background_dispatcher': 'yes'})
    with pytest.raises(Fault):
        HostPolicy.load(pol_bad, store3)


async def test_async_fifo_queue_and_dispatcher_handles_5_tasks_on_2_slots(tmp_path):
    store = Store(tmp_path / 'control')
    policy = FakePolicy(tmp_path)
    policy.max_concurrent_tasks = 2
    helper = FakeHelper()
    controller = HostController(store, policy, helper)
    host_tuple = (controller, store, policy, helper)

    created = [create(host_tuple, f'q-{i}') for i in range(5)]
    tids = [c['task_id'] for c in created]

    # Submit all 5 concurrently with async_dispatch=True: zero native_busy errors, all return queued immediately
    subs = await asyncio.gather(*[
        controller.submit(tid, f'q-{i}:submit', async_dispatch=True)
        for i, tid in enumerate(tids)
    ])
    assert [s['state'] for s in subs] == ['queued'] * 5
    assert all(s['dispatch_queued'] is True for s in subs)
    assert [s['queue_position'] for s in subs] == [1, 2, 3, 4, 5]

    # Idempotent retry returns the same queued status; conflicting key raises
    again = await controller.submit(tids[0], 'q-0:submit', async_dispatch=True)
    assert again['dispatch_queued'] is True
    with pytest.raises(Fault):
        await controller.submit(tids[0], 'q-0:other', async_dispatch=True)

    stop_event = asyncio.Event()
    disp = asyncio.create_task(controller.run_dispatcher(stop_event))
    try:
        # Wait for dispatcher to fill 2/2 slots in FIFO order (tids[0], tids[1])
        for _ in range(50):
            statuses = [controller.status(t) for t in tids]
            if statuses[0]['state'] == 'running' and statuses[1]['state'] == 'running':
                break
            await asyncio.sleep(0.02)
        statuses = [controller.status(t) for t in tids]
        assert [s['state'] for s in statuses] == ['running', 'running', 'queued', 'queued', 'queued']
        assert [s['slot_held'] for s in statuses] == [True, True, False, False, False]

        # Complete & accept tids[0] -> dispatcher automatically admits tids[2]
        store.report(tids[0], tids[0], 'c-0', 'completed', '2026-12-01T14:00:00Z', 'done', '', [])
        controller.accept(tids[0], 1, {'ok': True}, revoke=True)
        for _ in range(50):
            if controller.status(tids[2])['state'] == 'running':
                break
            await asyncio.sleep(0.02)
        assert controller.status(tids[2])['state'] == 'running'
        assert controller.status(tids[3])['state'] == 'queued'

        # Complete remaining tasks as they become running
        for tid in tids[1:]:
            for _ in range(50):
                if controller.status(tid)['state'] == 'running':
                    break
                await asyncio.sleep(0.02)
            assert controller.status(tid)['state'] == 'running'
            ev = store.report(tid, tid, f'c-{tid}', 'completed', '2026-12-01T14:00:00Z', 'done', '', [])
            controller.accept(tid, ev['cursor'], {'ok': True}, revoke=True)

        assert all(controller.status(t)['state'] == 'stopped' for t in tids)
        assert all(controller.status(t)['slot_held'] is False for t in tids)
    finally:
        stop_event.set()
        await disp


async def test_dispatcher_requeues_on_user_active_without_failing(tmp_path):
    store = Store(tmp_path / 'control')
    policy = FakePolicy(tmp_path)
    policy.max_concurrent_tasks = 2

    class BusyOnceHelper(FakeHelper):
        def __init__(self):
            super().__init__()
            self.attempts = 0

        async def prepare(self, prompt_file, receipt_file, *, model):
            self.attempts += 1
            if self.attempts == 1:
                return {
                    'phase': 'prepare_new', 'native_phase': 'prepare_new',
                    'preparation_verified': False, 'preparation_no_effect': True,
                    'ui_mutation_possible': False, 'unsent_verified': True,
                    'send_attempted': False, 'submitted': False, 'error_code': 'user_active',
                }
            return await super().prepare(prompt_file, receipt_file, model=model)

    helper = BusyOnceHelper()
    controller = HostController(store, policy, helper)
    created = create((controller, store, policy, helper), 'u-1')
    tid = created['task_id']
    sub = await controller.submit(tid, 'u-1:submit', async_dispatch=True)
    assert sub['state'] == 'queued' and sub['dispatch_queued'] is True

    outcome1 = await controller._dispatch_next_queued()
    assert outcome1 == 'backoff'
    st1 = controller.status(tid)
    assert st1['state'] == 'queued'
    assert st1['dispatch_queued'] is True
    assert st1['slot_held'] is False
    assert st1['model'] == 'Neon' and st1['effort'] is None

    outcome2 = await controller._dispatch_next_queued()
    assert outcome2 == 'dispatched'
    st2 = controller.status(tid)
    assert st2['state'] == 'running'
    assert st2['slot_held'] is True
