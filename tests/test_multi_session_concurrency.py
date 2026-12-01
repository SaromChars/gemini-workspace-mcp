"""Tests for v0.6.0 multi-session concurrency (N>=3), UI dispatch lock, slot release, and CAS safety."""
import asyncio
import hashlib
import json
import shutil
import sys
from pathlib import Path

import pytest

from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.host_policy import HostPolicy
from gemini_workspace_mcp.policy import Fault, now
from gemini_workspace_mcp.resident_manage import release_slot
from gemini_workspace_mcp.store import Store

from .test_host_control import FakeHelper, FakePolicy, create
from .test_native_approval_control import create_rule, harness as _approval_harness

approval_harness = _approval_harness


def _make_controller(tmp_path, max_concurrent_tasks=3, helper=None):
    store = Store(tmp_path / 'control')
    policy = FakePolicy(tmp_path)
    policy.max_concurrent_tasks = max_concurrent_tasks
    helper = helper or FakeHelper()
    controller = HostController(store, policy, helper)
    return controller, store, policy, helper


def _write_policy_file(tmp_path, extra=None):
    private = tmp_path / 'private'
    private.mkdir(mode=0o700, exist_ok=True)
    work = tmp_path / 'work'
    work.mkdir(exist_ok=True)
    binaries = tmp_path / 'binaries'
    binaries.mkdir(exist_ok=True)
    binary = binaries / 'pinned-helper'
    if not binary.exists():
        shutil.copy2(Path(sys.executable).resolve(), binary)
    data = {
        'version': 1,
        'allowed_roots': {'work': {'path': str(work), 'mode': 'read_write'}},
        'max_ttl_seconds': 600,
        'max_queue': 16,
        'requests_per_minute': 60,
        'helper_path': str(binary),
        'helper_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'helper_timeout_seconds': 5,
        'private_dir': str(private),
        'origin_host': 'codex',
        'model': 'Neon',
    }
    if extra:
        data.update(extra)
    pol = private / 'policy.json'
    pol.write_text(json.dumps(data))
    pol.chmod(0o600)
    return pol, Store(tmp_path / 'control')


def test_policy_max_concurrent_tasks_default_and_validation(tmp_path):
    pol_path, store = _write_policy_file(tmp_path)
    loaded = HostPolicy.load(pol_path, store)
    assert loaded.max_concurrent_tasks == 3

    for valid in (1, 3, 8, 16):
        pol_path, store = _write_policy_file(tmp_path, {'max_concurrent_tasks': valid})
        assert HostPolicy.load(pol_path, store).max_concurrent_tasks == valid

    for invalid in (0, -1, 17, True, False, '3', 3.0, None):
        pol_path, store = _write_policy_file(tmp_path, {'max_concurrent_tasks': invalid})
        with pytest.raises(Fault) as exc:
            HostPolicy.load(pol_path, store)
        assert exc.value.code == 'invalid_policy'


async def test_three_concurrent_tasks_run_simultaneously_and_fourth_is_native_busy(tmp_path):
    host = _make_controller(tmp_path, max_concurrent_tasks=3)
    controller, store, _, _ = host
    tasks = [create(host, f'create-{i}') for i in range(4)]

    running = []
    for i in range(3):
        res = await controller.submit(tasks[i]['task_id'], f'submit-{i}')
        assert res['state'] == 'running' and res['slot_held'] is True
        running.append(res)

    for i in range(3):
        st = controller.status(tasks[i]['task_id'])
        assert st['state'] == 'running' and st['slot_held'] is True

    with pytest.raises(Fault) as exc:
        await controller.submit(tasks[3]['task_id'], 'submit-3')
    assert exc.value.code == 'native_busy'
    assert '3/3' in str(exc.value)

    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0] == 3


async def test_ui_dispatch_lock_serializes_concurrent_submits_without_blocking_pool(tmp_path):
    class SerializedHelper(FakeHelper):
        def __init__(self):
            super().__init__()
            self.in_ui = 0
            self.max_concurrent_ui = 0
            self.timeline = []

        async def prepare(self, prompt_file, receipt_file, *, model):
            self.in_ui += 1
            self.max_concurrent_ui = max(self.max_concurrent_ui, self.in_ui)
            tid = Path(receipt_file).parent.name
            self.timeline.append(('prepare_start', tid))
            await asyncio.sleep(0.02)
            self.timeline.append(('prepare_end', tid))
            self.in_ui -= 1
            return await super().prepare(prompt_file, receipt_file, model=model)

        async def send(self, prompt_file, receipt_file, *, model):
            self.in_ui += 1
            self.max_concurrent_ui = max(self.max_concurrent_ui, self.in_ui)
            tid = Path(receipt_file).parent.name
            self.timeline.append(('send_start', tid))
            await asyncio.sleep(0.02)
            self.timeline.append(('send_end', tid))
            self.in_ui -= 1
            return await super().send(prompt_file, receipt_file, model=model)

    helper = SerializedHelper()
    host = _make_controller(tmp_path, max_concurrent_tasks=3, helper=helper)
    controller, _, _, _ = host
    t1 = create(host, 'c1')['task_id']
    t2 = create(host, 'c2')['task_id']
    t3 = create(host, 'c3')['task_id']

    # Start t1 first so FIFO order is respected, then launch t2 and t3 concurrently
    # while t1 is inside prepare/send.
    sub1 = asyncio.create_task(controller.submit(t1, 's1'))
    await asyncio.sleep(0.005)
    sub2 = asyncio.create_task(controller.submit(t2, 's2'))
    await asyncio.sleep(0.005)
    sub3 = asyncio.create_task(controller.submit(t3, 's3'))

    r1, r2, r3 = await asyncio.gather(sub1, sub2, sub3)
    assert all(r['state'] == 'running' and r['slot_held'] is True for r in (r1, r2, r3))
    assert helper.max_concurrent_ui == 1
    # Verify prepare->send of t1 completed completely before t2 started prepare, etc.
    order = [entry[1] for entry in helper.timeline]
    assert order == [t1] * 4 + [t2] * 4 + [t3] * 4


async def test_accept_revoke_releases_slot_immediately_and_admits_fourth_task(tmp_path):
    host = _make_controller(tmp_path, max_concurrent_tasks=3)
    controller, store, policy, helper = host
    tasks = [create(host, f'c-{i}')['task_id'] for i in range(4)]

    for i in range(3):
        res = await controller.submit(tasks[i], f's-{i}')
        assert res['state'] == 'running' and res['slot_held'] is True

    # 4th is blocked while 3 are active.
    with pytest.raises(Fault) as exc:
        await controller.submit(tasks[3], 's-3')
    assert exc.value.code == 'native_busy'

    # Task 0 stages a file and reports completed (background tab, no AX reconcile).
    body = '{"task": 0}\n'
    store.stage_file(tasks[0], 'work', 'out0.json', body, hashlib.sha256(body.encode()).hexdigest(), None, len(body))
    event = store.report(tasks[0], tasks[0], 'done-0', 'completed', '2026-12-01T00:00:00+00:00', 'done')

    applied = controller.apply(tasks[0])
    assert applied['count'] == 1
    assert (policy.root / 'out0.json').read_text() == body

    accepted = controller.accept(tasks[0], event['cursor'], {'verified': True}, revoke=True)
    assert accepted['revoked'] is True
    assert accepted['slot_held'] is False
    assert accepted['cleanup_pending'] is False
    assert accepted['state'] == 'stopped'

    # Tasks 1 and 2 are still running and hold their slots.
    assert controller.status(tasks[1])['slot_held'] is True
    assert controller.status(tasks[2])['slot_held'] is True

    # Task 3 can now submit immediately while tasks 1 and 2 continue running!
    r4 = await controller.submit(tasks[3], 's-3')
    assert r4['state'] == 'running' and r4['slot_held'] is True

    # Operator release_slot releases only task 1, leaving tasks 2 and 3 intact.
    store.revoke(tasks[1])
    released = release_slot(store.directory, tasks[1], 'operator verified stop', True)
    assert released['slot_held'] is False and released['state'] == 'cancelled'
    assert controller.status(tasks[1])['slot_held'] is False
    assert controller.status(tasks[2])['slot_held'] is True
    assert controller.status(tasks[3])['slot_held'] is True


async def test_concurrent_staged_files_disjoint_succeed_and_conflicting_cas_fails(tmp_path):
    host = _make_controller(tmp_path, max_concurrent_tasks=3)
    controller, store, policy, _ = host
    shared_path = policy.root / 'shared.txt'
    shared_path.write_text('v0\n')
    v0_sha = hashlib.sha256(b'v0\n').hexdigest()

    t1 = create(host, 'c-1')['task_id']
    t2 = create(host, 'c-2')['task_id']
    t3 = create(host, 'c-3')['task_id']
    for idx, tid in enumerate((t1, t2, t3)):
        assert (await controller.submit(tid, f's-{idx}'))['state'] == 'running'

    # Disjoint files staged concurrently by t1 and t2 apply cleanly.
    b1, b2 = 'file-one\n', 'file-two\n'
    store.stage_file(t1, 'work', 'one.txt', b1, hashlib.sha256(b1.encode()).hexdigest(), None, len(b1))
    store.stage_file(t2, 'work', 'two.txt', b2, hashlib.sha256(b2.encode()).hexdigest(), None, len(b2))
    assert controller.apply(t1)['count'] == 1
    assert controller.apply(t2)['count'] == 1
    assert (policy.root / 'one.txt').read_text() == b1
    assert (policy.root / 'two.txt').read_text() == b2

    # Conflicting updates to shared.txt both expecting v0_sha: first succeeds, second fails CAS.
    u1, u2 = 'from-t1\n', 'from-t3\n'
    store.stage_file(t1, 'work', 'shared.txt', u1, hashlib.sha256(u1.encode()).hexdigest(), v0_sha, len(u1))
    store.stage_file(t3, 'work', 'shared.txt', u2, hashlib.sha256(u2.encode()).hexdigest(), v0_sha, len(u2))
    assert controller.apply(t1)['count'] == 1
    assert shared_path.read_text() == u1

    with pytest.raises(Fault) as conflict:
        controller.apply(t3)
    assert conflict.value.code == 'write_conflict'
    assert shared_path.read_text() == u1


async def test_max_concurrent_tasks_one_preserves_single_slot(tmp_path):
    host = _make_controller(tmp_path, max_concurrent_tasks=1)
    controller, _, _, _ = host
    t1 = create(host, 'single-1')['task_id']
    t2 = create(host, 'single-2')['task_id']

    assert (await controller.submit(t1, 's1'))['state'] == 'running'
    with pytest.raises(Fault) as exc:
        await controller.submit(t2, 's2')
    assert exc.value.code == 'native_busy'
    assert '1/1' in str(exc.value)


def test_legacy_singleton_host_slot_migrates_cleanly(tmp_path):
    store = Store(tmp_path / 'control')
    policy = FakePolicy(tmp_path)
    policy.max_concurrent_tasks = 3
    helper = FakeHelper()

    # Create a legacy v0.5.0 host_slot table with singleton=1 before HostController init.
    with store.connect() as db:
        db.executescript('''
            CREATE TABLE host_slot (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                task_id TEXT NOT NULL UNIQUE
            );
            INSERT INTO host_slot(singleton, task_id) VALUES(1, 'host-0123456789abcdef0123456789abcdef');
        ''')

    controller = HostController(store, policy, helper, recover_on_start=False)
    with store.connect() as db:
        cols = {row[1] for row in db.execute('PRAGMA table_info(host_slot)')}
        assert 'singleton' not in cols
        assert cols == {'task_id', 'acquired_at'}
        rows = db.execute('SELECT task_id FROM host_slot').fetchall()
        assert [r['task_id'] for r in rows] == ['host-0123456789abcdef0123456789abcdef']
        # Confirm multiple rows can now be inserted into migrated host_slot.
        db.execute('INSERT INTO host_slot(task_id, acquired_at) VALUES(?, ?)', ('host-fedcba9876543210fedcba9876543210', now()))
        assert db.execute('SELECT COUNT(*) FROM host_slot').fetchone()[0] == 2


async def test_run_task_waits_for_mcp_events_even_when_native_approval_blocked(approval_harness):
    h = approval_harness

    async def blocked_inspect_approval(receipt_file, prompt_file, output_file, *, model):
        return {'state': 'blocked', 'error_code': 'approval_attestation_guard_changed'}

    h.helper.inspect_approval = blocked_inspect_approval

    async def stage_and_report_after_delay(task_id):
        await asyncio.sleep(0.05)
        body = '{"staged": true}\n'
        h.store.stage_file(task_id, 'work', 'staged.json', body, hashlib.sha256(body.encode()).hexdigest(), None, len(body))
        h.store.report(task_id, task_id, 'done-staged', 'completed', '2026-12-01T09:00:00+00:00', 'done', '', [])

    original_send = h.helper.send

    async def send_and_schedule(prompt_file, receipt_file, *, model):
        res = await original_send(prompt_file, receipt_file, model=model)
        tid = Path(receipt_file).parent.name
        asyncio.create_task(stage_and_report_after_delay(tid))
        return res

    h.helper.send = send_and_schedule
    result = await h.controller.run_task(
        'run-blocked-approval',
        'Stage staged.json and report completed.',
        {'work': str(h.policy.root)},
        'read_write',
        300,
        'origin-run',
        native_write_rules=[create_rule('staged.json')],
        wait_seconds=5,
        auto_accept=True,
    )
    assert result['delivery_status'] == 'host_received'
    assert result['revoked'] is True
    assert result['slot_held'] is False
    assert result['state'] == 'stopped'
    assert result['native_approval']['status'] == 'blocked'
    assert result['applied'][0]['path'] == 'staged.json'
    assert (h.policy.root / 'staged.json').read_text() == '{"staged": true}\n'
