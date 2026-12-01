"""Tests for objective per-task MCP tool call metrics (counts and UTF-8 bytes)."""
import json
from pathlib import Path

from gemini_workspace_mcp.persistent import create_persistent_server
from .test_unsent_recovery import Harness

OBSERVED = '2026-12-01T00:00:00+00:00'


def _canonical_bytes(value) -> int:
    return len(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))


def test_new_task_starts_with_empty_mcp_metrics(tmp_path):
    h = Harness(tmp_path)
    created = h.controller.create('metrics-empty', 'Inspect workspace', {'work': str(h.policy.root)}, 'read_only', 60, 'origin')
    metrics = created['mcp_metrics']
    assert metrics['total_calls'] == 0
    assert metrics['total_errors'] == 0
    assert metrics['total_request_bytes'] == 0
    assert metrics['total_response_bytes'] == 0
    assert metrics['by_tool'] == {}
    assert metrics['official_model_tokens'] is None
    assert 'Native Gemini Mac App' in metrics['official_model_tokens_note']


async def test_authorized_worker_calls_accumulate_metrics_and_exclude_capability(tmp_path):
    h = Harness(tmp_path)
    (h.policy.root / 'hello.txt').write_text('hello world\n', encoding='utf-8')
    created = h.controller.create('metrics-auth', 'Read and stage', {'work': str(h.policy.root)}, 'read_write', 60, 'origin')
    task_id = created['task_id']
    with h.store.connect() as db:
        row = db.execute('SELECT paths FROM host_jobs WHERE task_id=?', (task_id,)).fetchone()
        cap_path = json.loads(row['paths'])['capability']
    cap_secret = json.loads(Path(cap_path).read_text(encoding='utf-8'))['capability']

    worker = create_persistent_server(h.store)

    r_info = await worker.call_tool('task_info', {'task_id': task_id, 'capability': cap_secret})
    assert r_info.isError is False

    r_list = await worker.call_tool('workspace_list', {'task_id': task_id, 'capability': cap_secret, 'root': 'work'})
    assert r_list.isError is False

    r_read = await worker.call_tool('workspace_read', {'task_id': task_id, 'capability': cap_secret, 'root': 'work', 'path': 'hello.txt'})
    assert r_read.isError is False

    r_err = await worker.call_tool('workspace_read', {'task_id': task_id, 'capability': cap_secret, 'root': 'work', 'path': 'missing.txt'})
    assert r_err.isError is True

    r_stage = await worker.call_tool('task_stage_file', {
        'task_id': task_id,
        'capability': cap_secret,
        'root': 'work',
        'path': 'out.txt',
        'content': 'staged ok\n',
    })
    assert r_stage.isError is False

    r_report = await worker.call_tool('task_report', {
        'task_id': task_id,
        'capability': cap_secret,
        'dedup_key': 'done-1',
        'kind': 'completed',
        'observed_at': OBSERVED,
        'summary': 'completed',
    })
    assert r_report.isError is False

    status = h.controller.status(task_id)
    metrics = status['mcp_metrics']
    assert metrics['total_calls'] == 6
    assert metrics['total_errors'] == 1
    assert metrics['official_model_tokens'] is None
    assert set(metrics['by_tool'].keys()) == {'task_info', 'workspace_list', 'workspace_read', 'task_stage_file', 'task_report'}

    assert metrics['by_tool']['task_info']['calls'] == 1
    assert metrics['by_tool']['task_info']['errors'] == 0
    assert metrics['by_tool']['task_info']['request_bytes'] == _canonical_bytes({'task_id': task_id})
    assert metrics['by_tool']['task_info']['response_bytes'] == _canonical_bytes(r_info.structuredContent)

    assert metrics['by_tool']['workspace_read']['calls'] == 2
    assert metrics['by_tool']['workspace_read']['errors'] == 1
    expected_read_req = (
        _canonical_bytes({'task_id': task_id, 'root': 'work', 'path': 'hello.txt'})
        + _canonical_bytes({'task_id': task_id, 'root': 'work', 'path': 'missing.txt'})
    )
    expected_read_resp = _canonical_bytes(r_read.structuredContent) + _canonical_bytes(r_err.structuredContent)
    assert metrics['by_tool']['workspace_read']['request_bytes'] == expected_read_req
    assert metrics['by_tool']['workspace_read']['response_bytes'] == expected_read_resp

    # Verify HostController.result and HostController.accept also expose mcp_metrics
    res = h.controller.result(task_id)
    assert res['mcp_metrics'] == metrics
    cursor = res['events'][-1]['cursor']
    accepted = h.controller.accept(task_id, cursor, {'accepted': True}, revoke=True)
    assert accepted['mcp_metrics'] == metrics


async def test_unauthorized_and_revoked_calls_do_not_mutate_metrics(tmp_path):
    h = Harness(tmp_path)
    created = h.controller.create('metrics-unauth', 'Read only', {'work': str(h.policy.root)}, 'read_only', 60, 'origin')
    task_id = created['task_id']
    with h.store.connect() as db:
        row = db.execute('SELECT paths FROM host_jobs WHERE task_id=?', (task_id,)).fetchone()
        cap_path = json.loads(row['paths'])['capability']
    cap_secret = json.loads(Path(cap_path).read_text(encoding='utf-8'))['capability']

    worker = create_persistent_server(h.store)

    bad_cap = await worker.call_tool('task_info', {'task_id': task_id, 'capability': 'gwmcp_wrong_token'})
    assert bad_cap.isError is True
    assert h.controller.status(task_id)['mcp_metrics']['total_calls'] == 0

    ok_call = await worker.call_tool('task_info', {'task_id': task_id, 'capability': cap_secret})
    assert ok_call.isError is False
    assert h.controller.status(task_id)['mcp_metrics']['total_calls'] == 1

    # Revoke task and try again -> should fail auth and not increment metrics
    with h.store.connect() as db:
        db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
    revoked_call = await worker.call_tool('task_info', {'task_id': task_id, 'capability': cap_secret})
    assert revoked_call.isError is True
    assert h.controller.status(task_id)['mcp_metrics']['total_calls'] == 1
