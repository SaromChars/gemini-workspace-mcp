import asyncio

import pytest

from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.workspace import Workspace

OBSERVED = '2026-12-01T00:00:00+00:00'


def report(store, task='task-a', key='event-1', **kwargs):
    return store.report(task, task, key, kwargs.pop('kind', 'blocked'), OBSERVED,
                        kwargs.pop('summary', 'Needs review'), **kwargs)


def fault(call, expected):
    with pytest.raises(Fault) as caught:
        call()
    assert caught.value.code == expected


def test_read_only_workspace_still_reports_and_binds_origin(sandbox):
    store, _, root, config = sandbox
    store.register('read-only', {'work': str(root)}, 'read_only', config['expires_at'], 'codex', 'exact-origin')
    workspace = Workspace(store, 'read-only')
    assert workspace.read('work', 'sample.txt')['content']
    fault(lambda: workspace.write('work', 'new.txt', 'forbidden'), 'read_only')
    event = report(store, 'read-only')
    assert event['origin'] == {'host': 'codex', 'id': 'exact-origin'}
    assert event['event_stored'] and not event['delivery_accepted'] and not event['agent_resumed']
    assert event['delivery_status'] == 'pending_pickup'
    assert not (root / 'new.txt').exists()


def test_cross_task_report_rejected_and_event_queries_isolated(sandbox):
    store, _, root, config = sandbox
    store.register('task-b', {'work': str(root)}, 'read_only', config['expires_at'], 'codex', 'origin-b')
    fault(lambda: store.report('task-a', 'task-b', 'key', 'completed', OBSERVED, 'wrong'), 'task_mismatch')
    first = report(store, 'task-a')
    second = report(store, 'task-b')
    assert [e['cursor'] for e in store.events('task-a')['events']] == [first['cursor']]
    assert [e['cursor'] for e in store.events('task-b')['events']] == [second['cursor']]


def test_deduplication_conflict_and_restart_persistence(sandbox):
    store, _, _, _ = sandbox
    first = report(store, evidence=['sample.txt'], needed_input='Approve review')
    duplicate = report(store, evidence=['sample.txt'], needed_input='Approve review')
    assert first['cursor'] == duplicate['cursor'] and not first['duplicate'] and duplicate['duplicate']
    assert first['received_at'] == duplicate['received_at']
    fault(lambda: report(store, summary='Different payload'), 'dedup_conflict')
    restored = Store(store.directory)
    event = restored.events('task-a')['events'][0]
    assert event['cursor'] == first['cursor']
    assert event['needed_input'] == 'Approve review' and event['evidence'] == ['sample.txt']
    assert len(restored.events('task-a')['events']) == 1


def test_event_pagination_preserves_cursor(sandbox):
    store, _, _, _ = sandbox
    events = [report(store, key=f'event-{i}') for i in range(5)]
    page1 = store.events('task-a', limit=2)
    page2 = store.events('task-a', after=page1['next_cursor'], limit=2)
    page3 = store.events('task-a', after=page2['next_cursor'], limit=2)
    assert page1['has_more'] and page2['has_more'] and not page3['has_more']
    assert [e['cursor'] for p in (page1, page2, page3) for e in p['events']] == [e['cursor'] for e in events]
    empty = store.events('task-a', after=page3['next_cursor'])
    assert empty['next_cursor'] == page3['next_cursor'] and empty['events'] == []


@pytest.mark.parametrize('state', ['revoked', 'expired'])
def test_permission_rechecked_and_host_can_read_old_events(sandbox, monkeypatch, state):
    store, workspace, _, _ = sandbox
    saved = report(store)
    if state == 'revoked':
        store.revoke('task-a')
    else:
        monkeypatch.setattr('gemini_workspace_mcp.store.now', lambda: '9999-01-01T00:00:00+00:00')
    for operation in (lambda: workspace.read('work', 'sample.txt'), lambda: workspace.write('work', 'new.txt', 'x'),
                      lambda: report(store, key='late'), lambda: store.events('task-a', active=True)):
        fault(operation, state)
    assert store.events('task-a')['events'][0]['cursor'] == saved['cursor']


async def test_wait_timeout_concurrent_report_and_cancellation(sandbox):
    store, _, _, _ = sandbox
    timed = await store.wait('task-a', after=0, timeout_seconds=0.01)
    assert timed['timed_out'] and timed['events'] == [] and timed['next_cursor'] == 0
    waiting = asyncio.create_task(store.wait('task-a', timeout_seconds=2))
    await asyncio.sleep(0.02)
    event = report(store)
    result = await asyncio.wait_for(waiting, 1)
    assert not result['timed_out'] and result['events'][0]['cursor'] == event['cursor']
    cancelled = asyncio.create_task(store.wait('task-a', after=event['cursor'], timeout_seconds=30))
    await asyncio.sleep(0.02)
    cancelled.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancelled
    assert report(store, key='still-works')['event_stored']


@pytest.mark.parametrize('kwargs', [{'after': -1}, {'after': True}, {'limit': 0}, {'limit': 101}])
def test_invalid_cursor_and_limits_rejected(sandbox, kwargs):
    store, _, _, _ = sandbox
    fault(lambda: store.events('task-a', **kwargs), 'invalid_input')


@pytest.mark.parametrize('timeout', [-1, 31, float('nan'), float('inf'), True])
async def test_invalid_wait_timeouts_rejected(sandbox, timeout):
    store, _, _, _ = sandbox
    with pytest.raises(Fault) as caught:
        await store.wait('task-a', timeout_seconds=timeout)
    assert caught.value.code == 'invalid_input'


def test_concurrent_duplicate_reports_publish_one_event(sandbox):
    from concurrent.futures import ThreadPoolExecutor
    store, _, _, _ = sandbox
    def worker(_):
        return report(Store(store.directory))
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(worker, range(8)))
    assert len({item['cursor'] for item in results}) == 1
    assert sum(not item['duplicate'] for item in results) == 1
    assert len(store.events('task-a')['events']) == 1
