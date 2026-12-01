import asyncio
import json
import select
import subprocess
import sys
from contextlib import asynccontextmanager
from datetime import timedelta

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .test_events import OBSERVED


@asynccontextmanager
async def session_for(store, task='task-a'):
    parameters = StdioServerParameters(command=sys.executable, args=[
        '-m', 'gemini_workspace_mcp', '--state-dir', str(store.directory), 'serve', '--task-id', task])
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as session:
            initialized = await session.initialize()
            yield session, initialized


def payload(result, *, error=False):
    assert result.isError is error
    data = result.structuredContent
    assert isinstance(data, dict)
    assert json.loads(result.content[0].text) == data
    assert data['ok'] is not error
    return data


def event_args(task='task-a', key='stdio-1'):
    return {'task_id': task, 'dedup_key': key, 'kind': 'completed', 'observed_at': OBSERVED,
            'summary': 'stdio probe completed', 'evidence': ['sample.txt']}


async def test_real_stdio_discovery_files_events_and_task_binding(sandbox):
    store, _, root, config = sandbox
    store.register('task-b', {'work': str(root)}, 'read_only', config['expires_at'], 'codex', 'other')
    async with session_for(store) as (session, initialized):
        assert initialized.protocolVersion == '2025-11-25'
        assert initialized.serverInfo.name == 'gemini-workspace'
        discovery = await session.list_tools()
        tools = {tool.name: tool for tool in discovery.tools}
        assert set(tools) == {'task_info', 'workspace_list', 'workspace_search', 'workspace_read', 'workspace_write',
                              'task_report', 'task_events', 'task_wait'}
        assert 'origin_id' not in tools['task_report'].inputSchema['properties']
        assert 'task_id' not in tools['workspace_read'].inputSchema['properties']
        info = payload(await session.call_tool('task_info'))
        assert info['task_id'] == 'task-a' and not info['host_wake_adapter'] and not info['command_execution']
        read = payload(await session.call_tool('workspace_read', {'root': 'work', 'path': 'sample.txt'}))
        assert 'needle 中文' in read['content']
        updated = payload(await session.call_tool('workspace_write', {
            'root': 'work', 'path': 'sample.txt', 'content': 'stdio changed\n', 'expected_sha256': read['sha256']}))
        assert (root / 'sample.txt').read_text() == 'stdio changed\n'
        bad = payload(await session.call_tool('workspace_write', {
            'root': 'work', 'path': 'sample.txt', 'content': 'clobber', 'expected_sha256': read['sha256']}), error=True)
        assert bad['error']['code'] == 'write_conflict'
        path_error = payload(await session.call_tool('workspace_read', {'root': 'work', 'path': '../outside'}), error=True)
        assert path_error['error']['code'] == 'invalid_path'
        mismatch = payload(await session.call_tool('task_report', event_args('task-b')), error=True)
        assert mismatch['error']['code'] == 'task_mismatch'
        event = payload(await session.call_tool('task_report', event_args()))
        assert event['origin'] == {'host': 'codex', 'id': 'origin-a'} and event['event_stored']
        assert not event['delivery_accepted'] and not event['agent_resumed']
        duplicate = payload(await session.call_tool('task_report', event_args()))
        assert duplicate['duplicate'] and duplicate['cursor'] == event['cursor']
        events = payload(await session.call_tool('task_events'))
        assert len(events['events']) == 1 and events['events'][0]['cursor'] == event['cursor']
        assert updated['sha256'] != read['sha256']
    async with session_for(store) as (restarted, _):
        events = payload(await restarted.call_tool('task_events'))
        assert events['events'][0]['cursor'] == event['cursor']
    assert store.events('task-b')['events'] == []


async def test_real_stdio_read_only_can_report_and_revocation_is_live(sandbox):
    store, _, root, config = sandbox
    store.register('read-only', {'work': str(root)}, 'read_only', config['expires_at'], 'codex', 'readonly-origin')
    async with session_for(store, 'read-only') as (session, _):
        refused = payload(await session.call_tool('workspace_write', {'root': 'work', 'path': 'no.txt', 'content': 'x'}), error=True)
        assert refused['error']['code'] == 'read_only'
        event = payload(await session.call_tool('task_report', event_args('read-only')))
        assert event['event_stored']
        store.revoke('read-only')
        revoked = payload(await session.call_tool('workspace_read', {'root': 'work', 'path': 'sample.txt'}), error=True)
        assert revoked['error']['code'] == 'revoked'
        assert payload(await session.call_tool('task_events'), error=True)['error']['code'] == 'revoked'
    assert not (root / 'no.txt').exists()
    assert len(store.events('read-only')['events']) == 1


async def test_real_stdio_wait_allows_concurrent_report_and_cancel(sandbox):
    store, _, _, _ = sandbox
    async with session_for(store) as (session, _):
        timed = payload(await session.call_tool('task_wait', {'after': 0, 'timeout_seconds': 0.01}))
        assert timed['timed_out'] and timed['next_cursor'] == 0
        waiting = asyncio.create_task(session.call_tool('task_wait', {'after': 0, 'timeout_seconds': 5}))
        await asyncio.sleep(0.05)
        event = payload(await session.call_tool('task_report', event_args()))
        result = payload(await asyncio.wait_for(waiting, 2))
        assert result['events'][0]['cursor'] == event['cursor'] and not result['timed_out']
        cancelled = asyncio.create_task(session.call_tool('task_wait', {'after': event['cursor'], 'timeout_seconds': 30}))
        await asyncio.sleep(0.05)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        assert payload(await session.call_tool('task_info'))['task_id'] == 'task-a'
        next_event = payload(await session.call_tool('task_report', event_args(key='after-cancel')))
        assert next_event['cursor'] > event['cursor']


@pytest.mark.parametrize('version', ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'])
def test_real_stdio_initialize_and_tool_discovery_per_version(sandbox, version):
    store, _, _, _ = sandbox
    command = [sys.executable, '-m', 'gemini_workspace_mcp', '--state-dir', str(store.directory), 'serve', '--task-id', 'task-a']
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    def send(message):
        process.stdin.write(json.dumps(message) + '\n')
        process.stdin.flush()
    def receive():
        ready, _, _ = select.select([process.stdout], [], [], 10)
        assert ready, 'stdio response timed out'
        line = process.stdout.readline()
        assert line, 'service exited before sending response'
        return json.loads(line)
    try:
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': version, 'capabilities': {}, 'clientInfo': {'name': 'version-probe', 'version': '1'}}})
        initialized = receive()
        assert initialized['id'] == 1 and initialized['result']['protocolVersion'] == version
        send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        send({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}})
        discovery = receive()
        assert discovery['id'] == 2
        assert 'workspace_read' in {tool['name'] for tool in discovery['result']['tools']}
    finally:
        process.stdin.close()
        process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()
