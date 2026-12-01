"""Real generated MCP sessions distinguish report commit from response delivery."""
import asyncio
import json
import sys
import tempfile
from datetime import timedelta

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from gemini_workspace_mcp import diagnostics
from gemini_workspace_mcp.persistent import create_persistent_server
from gemini_workspace_mcp.policy import now
from .test_persistent import grants, no_secret
from .test_resident_transport import backend, sdk_client, socket_path, PROXY


def report_args(grants, *, key='trace-report'):
    return {'task_id': 'grant-a', 'capability': grants.tokens['grant-a'], 'dedup_key': key,
            'kind': 'completed', 'observed_at': now(), 'summary': 'PRIVATE_SUMMARY_SENTINEL',
            'evidence': ['PRIVATE_ARTIFACT_SENTINEL']}


def task_records(records, phase=None):
    return [r for r in records if r['tool'] == 'task_report' and (phase is None or r['phase'] == phase)]


async def test_report_trace_commits_before_handler_end_and_backend_response(grants, socket_path, monkeypatch):
    grants.grant()
    records = []
    monkeypatch.setattr(diagnostics, '_enqueue', records.append)
    args = report_args(grants)
    async with backend(socket_path, lambda: create_persistent_server(grants.store)):
        async with sdk_client(socket_path) as (session, _):
            await session.initialize()
            report = await session.call_tool('task_report', args)
            assert not report.isError and report.structuredContent['event_stored']
    trace = task_records(records)
    phases = [r['phase'] for r in trace]
    assert phases == ['received', 'handler_start', 'report_begin', 'report_locked', 'report_commit',
                      'handler_end', 'response_sent']
    assert len({r['session'] for r in trace}) == 1
    assert len({r['id_hash'] for r in trace}) == 1 and trace[0]['id_hash'] is not None
    assert all(r['fault'] == 'ok' for r in trace)
    serialized = json.dumps(records)
    no_secret(serialized, grants.tokens.values())
    assert all(value not in serialized for value in ('PRIVATE_SUMMARY_SENTINEL', 'PRIVATE_ARTIFACT_SENTINEL',
                                                     str(grants.base), 'grant-a'))


async def test_storage_failure_never_emits_commit_and_revocation_never_begins(grants, socket_path, monkeypatch):
    grants.grant()
    with grants.store.connect() as db:
        db.execute("CREATE TRIGGER reject_trace BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'PRIVATE_DB_ERROR'); END")
    records = []
    monkeypatch.setattr(diagnostics, '_enqueue', records.append)
    async with backend(socket_path, lambda: create_persistent_server(grants.store)):
        async with sdk_client(socket_path) as (session, _):
            await session.initialize()
            failed = await session.call_tool('task_report', report_args(grants))
            assert failed.isError and failed.structuredContent['error']['code'] == 'storage_error'
            assert [r['phase'] for r in task_records(records)] == ['received', 'handler_start', 'report_begin',
                                                                  'report_locked', 'handler_end', 'response_sent']
            assert task_records(records, 'handler_end')[-1]['fault'] == 'storage_error'
            assert grants.store.events('grant-a')['events'] == []
            records.clear()
            grants.store.revoke('grant-a')
            denied = await session.call_tool('task_report', report_args(grants))
            assert denied.isError and denied.structuredContent['error']['code'] == 'revoked'
            assert [r['phase'] for r in task_records(records)] == ['received', 'handler_start', 'handler_end', 'response_sent']
            assert task_records(records, 'handler_end')[-1]['fault'] == 'revoked'
    assert 'PRIVATE_DB_ERROR' not in json.dumps(records)


async def test_real_proxy_records_receive_forward_and_response_without_payload(grants, socket_path):
    grants.grant()
    async with backend(socket_path, lambda: create_persistent_server(grants.store)):
        with tempfile.TemporaryFile(mode='w+') as errlog:
            async with stdio_client(StdioServerParameters(command=sys.executable,
                                    args=['-c', PROXY, str(socket_path)]), errlog=errlog) as (reader, writer):
                async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=3)) as session:
                    await session.initialize()
                    result = await session.call_tool('task_report', report_args(grants))
                    assert result.structuredContent['event_stored']
                    # The bounded logger is asynchronous and never delays the RPC.
                    for _ in range(100):
                        errlog.seek(0)
                        lines = errlog.read()
                        trace = [json.loads(line) for line in lines.splitlines()]
                        phases = [r['phase'] for r in task_records(trace)]
                        if 'response_sent' in phases:
                            break
                        await asyncio.sleep(.01)
                    assert phases == ['received', 'forwarded', 'response_received', 'response_sent']
                    assert all(r['scope'] == 'proxy' for r in trace)
                    no_secret(lines, grants.tokens.values())
                    assert all(value not in lines for value in ('PRIVATE_SUMMARY_SENTINEL', 'PRIVATE_ARTIFACT_SENTINEL',
                                                               str(grants.base), 'grant-a'))


async def test_disconnected_wait_logs_handler_cancel_without_report(grants, socket_path, monkeypatch):
    grants.grant()
    records = []
    monkeypatch.setattr(diagnostics, '_enqueue', records.append)
    async with backend(socket_path, lambda: create_persistent_server(grants.store)):
        async with sdk_client(socket_path) as (session, writer):
            await session.initialize()
            waiting = asyncio.create_task(session.call_tool('task_wait', {'task_id': 'grant-a',
                                  'capability': grants.tokens['grant-a'], 'timeout_seconds': 30}))
            try:
                for _ in range(100):
                    if any(r['tool'] == 'task_wait' and r['phase'] == 'handler_start' for r in records):
                        break
                    await asyncio.sleep(.01)
                else:
                    pytest.fail('Generated wait did not enter its handler')
                writer.close()
                await asyncio.gather(waiting, return_exceptions=True)
            finally:
                if not waiting.done():
                    waiting.cancel()
                    await asyncio.gather(waiting, return_exceptions=True)
    cancelled = [r for r in records if r['tool'] == 'task_wait' and r['phase'] == 'handler_cancel']
    assert len(cancelled) == 1 and cancelled[0]['fault'] == 'cancelled'
    assert not task_records(records, 'report_commit')
    assert grants.store.events('grant-a')['events'] == []
