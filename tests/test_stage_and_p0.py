"""Tests for task_stage_file, host_task_apply (including failure/retry/concurrency), details newline preservation, and host_task_run."""
import asyncio
import hashlib
import json

import pytest

from gemini_workspace_mcp.host_server import create_host_server
from gemini_workspace_mcp.native_approval import parse_details
from gemini_workspace_mcp.persistent import create_persistent_server
from gemini_workspace_mcp.policy import Fault
from .test_native_approval_control import create_rule, harness as _approval_harness
from .test_unsent_recovery import Harness as UnsentHarness

harness = _approval_harness


def test_parse_details_preserves_trailing_newline_and_rejects_embedded_labels():
    no_nl = (
        'Capability: gwmcp_abc123\n'
        'Content: {"a":1,"b":2}\n'
        'Expected Sha256: <null>\n'
        'Path: summary.json\n'
        'Root: workspace\n'
        'Task Id: host-0123456789abcdef0123456789abcdef'
    )
    with_nl = (
        'Capability: gwmcp_abc123\n'
        'Content: {"a":1,"b":2}\n\n'
        'Expected Sha256: <null>\n'
        'Path: summary.json\n'
        'Root: workspace\n'
        'Task Id: host-0123456789abcdef0123456789abcdef'
    )
    assert parse_details(no_nl)['content'] == '{"a":1,"b":2}'
    assert parse_details(with_nl)['content'] == '{"a":1,"b":2}\n'

    injected = (
        'Capability: gwmcp_abc123\n'
        'Content: hi\nPath: evil.txt\n'
        'Expected Sha256: <null>\n'
        'Path: summary.json\n'
        'Root: workspace\n'
        'Task Id: host-0123456789abcdef0123456789abcdef'
    )
    with pytest.raises(Fault) as exc:
        parse_details(injected)
    assert exc.value.code == 'approval_details_invalid'


def test_stage_file_enforces_rules_and_host_apply_handles_retry_and_concurrency(harness):
    async def run():
        await harness.start(rules=[create_rule('a.json'), create_rule('b.json')])
        cred = json.loads((harness.policy.private_dir / harness.task_id / 'capability.json').read_text())
        cap = cred['capability']
        worker = create_persistent_server(harness.store)
        host = create_host_server(harness.controller)

        # Verify annotations
        w_tools = {t.name: t for t in await worker.list_tools()}
        assert w_tools['task_stage_file'].annotations.readOnlyHint is False
        assert w_tools['task_stage_file'].annotations.destructiveHint is False
        assert w_tools['task_stage_file'].annotations.idempotentHint is True
        h_tools = {t.name: t for t in await host.list_tools()}
        assert h_tools['host_task_apply'].annotations.destructiveHint is True
        assert h_tools['host_task_apply'].annotations.idempotentHint is False

        # Rule-outside path rejected at worker side for both stage and write
        for tool_name in ('task_stage_file', 'workspace_write'):
            denied = await worker.call_tool(tool_name, {
                'task_id': harness.task_id, 'capability': cap,
                'root': 'work', 'path': 'forbidden.txt', 'content': 'nope', 'expected_sha256': None,
            })
            assert denied.isError is True
            assert denied.structuredContent['error']['code'] == 'approval_target_denied'

        # Stage two files without modifying disk
        for path, body in (('a.json', '{"v":1}'), ('b.json', '{"v":2}')):
            res = await worker.call_tool('task_stage_file', {
                'task_id': harness.task_id, 'capability': cap,
                'root': 'work', 'path': path, 'content': body, 'expected_sha256': None,
            })
            assert res.isError is False
            assert not (harness.policy.root / path).exists()

        # Simulate crash after writing a.json before deleting staged row -> retry must succeed idempotently!
        (harness.policy.root / 'a.json').write_text('{"v":1}')
        applied = harness.controller.apply(harness.task_id)
        assert applied['count'] == 2
        assert 'content' not in json.dumps(applied)
        assert (harness.policy.root / 'a.json').read_text() == '{"v":1}'
        assert (harness.policy.root / 'b.json').read_text() == '{"v":2}'
        assert harness.store.staged_files(harness.task_id) == []

        # Conditional delete never removes a newer concurrent staged row
        sha_old = hashlib.sha256(b'old').hexdigest()
        sha_new = hashlib.sha256(b'new').hexdigest()
        harness.store.stage_file(harness.task_id, 'work', 'a.json', 'old', sha_old, None, 3)
        old_ts = harness.store.staged_files(harness.task_id)[0]['updated_at']
        harness.store.stage_file(harness.task_id, 'work', 'a.json', 'new', sha_new, None, 3)
        deleted = harness.store.delete_staged_file(harness.task_id, 'work', 'a.json',
                                                   content_sha256=sha_old, updated_at=old_ts)
        assert deleted == 0
        remaining = harness.store.staged_files(harness.task_id)
        assert len(remaining) == 1 and remaining[0]['content_sha256'] == sha_new

        # Revoked task cannot apply
        harness.store.revoke(harness.task_id)
        with pytest.raises(Fault) as exc:
            harness.controller.apply(harness.task_id)
        assert exc.value.code == 'revoked'

    asyncio.run(run())


def test_host_task_run_applies_staged_files_before_auto_accept_revoke(tmp_path):
    async def run():
        h = UnsentHarness(tmp_path)
        h.helper.prepare_result = None

        async def submit_stage_and_report(receipt_file, prompt_file, *, model):
            res = await super(type(h.helper), h.helper).send(receipt_file, prompt_file, model=model)
            with h.store.connect() as db:
                tid = db.execute('SELECT task_id FROM host_jobs ORDER BY sequence DESC LIMIT 1').fetchone()['task_id']
            body = '{"sum":88}'
            h.store.stage_file(tid, 'work', 'out.json', body, hashlib.sha256(body.encode()).hexdigest(), None, len(body))
            h.store.report(tid, tid, 'completed-1', 'completed', '2026-12-01T09:00:00+00:00', 'done', '', [],
                           _authorize=lambda: h.store.task(tid, active=False))
            return res

        h.helper.send = submit_stage_and_report
        result = await h.controller.run_task(
            'run-stage-1', 'Compute and stage', {'work': str(h.policy.root)}, 'read_write',
            300, 'origin-run', native_write_rules=(), wait_seconds=5, auto_accept=True,
        )
        assert result['delivery_status'] == 'host_received'
        assert result['revoked'] is True
        assert result['applied'][0]['path'] == 'out.json'
        assert (h.policy.root / 'out.json').read_text() == '{"sum":88}'

    asyncio.run(run())
