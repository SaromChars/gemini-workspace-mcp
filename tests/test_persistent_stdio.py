"""Real stable stdio/CLI reuse and secret-safe rejection probes."""
import asyncio
import json
import select
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import timedelta

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .test_persistent import GrantFixture, OBSERVED, no_secret


@pytest.fixture
def grants(tmp_path):
    return GrantFixture(tmp_path)


@asynccontextmanager
async def stable_session(grants):
    parameters = StdioServerParameters(command=sys.executable, args=[
        '-m', 'gemini_workspace_mcp', '--state-dir', str(grants.store.directory), 'serve'])
    with tempfile.TemporaryFile(mode='w+') as log:
        try:
            async with stdio_client(parameters, errlog=log) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as session:
                    initialized = await session.initialize()
                    yield session, initialized
        finally:
            log.seek(0)
            no_secret(log.read(), grants.tokens.values())


def auth(grants, task='grant-a'):
    return {'task_id': task, 'capability': grants.tokens[task]}


def checked(result, grants, *, error=False):
    no_secret(result.model_dump_json(), grants.tokens.values())
    if result.isError is not error:
        pytest.fail('Unexpected tool success/error status', pytrace=False)
    return result.structuredContent or {}


def report_args(grants, task='grant-a', key='stable-event'):
    return {**auth(grants, task), 'dedup_key': key, 'kind': 'completed', 'observed_at': OBSERVED,
            'summary': 'stable task result', 'evidence': ['sample.txt']}


async def test_stable_server_starts_without_grants_and_requires_explicit_credentials(grants):
    async with stable_session(grants) as (session, initialized):
        assert initialized.protocolVersion == '2025-11-25'
        tools = (await session.list_tools()).tools
        assert len(tools) == 9
        for tool in tools:
            assert {'task_id', 'capability'} <= set(tool.inputSchema['required'])
        checked(await session.call_tool('task_info', {}), grants, error=True)
        checked(await session.call_tool('task_info', {'task_id': 'unknown', 'capability': 'invalid'}), grants, error=True)


async def test_stable_connection_concurrent_tasks_old_capability_and_restart(grants):
    grants.grant('grant-a')
    grants.grant('grant-b', mode='read_only')
    async with stable_session(grants) as (session, _):
        async def read(task):
            result = checked(await session.call_tool('workspace_read', {**auth(grants, task), 'root': 'work', 'path': 'sample.txt'}), grants)
            assert result['content'] == task + ' data\n'
        await asyncio.gather(*[read('grant-a' if i % 2 else 'grant-b') for i in range(8)])
        for task, other in [('grant-a', 'grant-b'), ('grant-b', 'grant-a')]:
            checked(await session.call_tool('workspace_read', {'task_id': task, 'capability': grants.tokens[other],
                                                              'root': 'work', 'path': 'sample.txt'}), grants, error=True)
        checked(await session.call_tool('workspace_write', {**auth(grants, 'grant-b'), 'root': 'work', 'path': 'no.txt', 'content': 'denied'}), grants, error=True)
        written = checked(await session.call_tool('workspace_write', {**auth(grants), 'root': 'work', 'path': 'result.txt', 'content': 'result\n'}), grants)
        assert written['created']
        event = checked(await session.call_tool('task_report', report_args(grants)), grants)
        assert event['event_stored'] and not event['agent_resumed']
        info = checked(await session.call_tool('task_info', auth(grants)), grants)
        serialized = json.dumps(info)
        for forbidden in ('capability_hash', 'capability_file', str(grants.files['grant-a'])):
            if forbidden in serialized:
                pytest.fail('Task information revealed private capability metadata', pytrace=False)
        grants.store.revoke('grant-a')
        checked(await session.call_tool('task_info', auth(grants)), grants, error=True)
        await read('grant-b')
        grants.grant('grant-c')
        await read('grant-c')
        checked(await session.call_tool('task_info', {'task_id': 'grant-c', 'capability': grants.tokens['grant-a']}), grants, error=True)
    async with stable_session(grants) as (session, _):
        checked(await session.call_tool('task_info', auth(grants, 'grant-c')), grants)
        checked(await session.call_tool('task_info', auth(grants)), grants, error=True)
    assert grants.store.events('grant-a')['events'][0]['cursor'] == event['cursor']


async def test_stable_wait_rechecks_revoke_and_does_not_block_other_tasks(grants):
    grants.grant('grant-a')
    grants.grant('grant-b')
    async with stable_session(grants) as (session, _):
        waiting = asyncio.create_task(session.call_tool('task_wait', {**auth(grants), 'timeout_seconds': 5}))
        await asyncio.sleep(0.05)
        checked(await session.call_tool('task_report', report_args(grants, 'grant-b')), grants)
        assert not waiting.done()
        grants.store.revoke('grant-a')
        checked(await asyncio.wait_for(waiting, 2), grants, error=True)
        event = checked(await session.call_tool('task_events', auth(grants, 'grant-b')), grants)
        assert len(event['events']) == 1


async def test_stable_validation_unknown_tool_and_payloads_never_echo_capability(grants):
    grants.grant()
    token = grants.tokens['grant-a']
    async with stable_session(grants) as (session, _):
        cases = [
            ('workspace_read', auth(grants)),
            ('workspace_read', {**auth(grants), 'root': 'work', 'path': [token]}),
            ('workspace_read', {**auth(grants), 'root': 'work', 'path': token}),
            ('workspace_write', {**auth(grants), 'root': 'work', 'path': 'secret.txt', 'content': token}),
            ('task_report', {**report_args(grants), 'summary': token}),
            ('task_report', {**report_args(grants), 'evidence': [token]}),
            ('missing_' + token, auth(grants)),
        ]
        for name, arguments in cases:
            checked(await session.call_tool(name, arguments), grants, error=True)
        assert not (grants.roots['grant-a'] / 'secret.txt').exists()
        assert grants.store.events('grant-a')['events'] == []
        # If a host accidentally placed a token in a file, the model must not receive it.
        (grants.roots['grant-a'] / 'host-secret.txt').write_text('prefix ' + token + ' suffix')
        result = await session.call_tool('workspace_read', {**auth(grants), 'root': 'work', 'path': 'host-secret.txt'})
        no_secret(result.model_dump_json(), [token])


def test_grant_cli_ack_and_legacy_serve_cannot_bypass_capability(grants):
    root = grants.base / 'cli-work'
    root.mkdir()
    credential = grants.private / 'cli.json'
    command = [sys.executable, '-m', 'gemini_workspace_mcp', '--state-dir', str(grants.store.directory)]
    created = subprocess.run([*command, 'grant', '--task-id', 'cli-grant', '--root', f'work={root}',
                              '--mode', 'read_write', '--expires-at', grants.expiry, '--origin-host', 'codex',
                              '--origin-id', 'cli-origin', '--capability-file', str(credential)],
                             capture_output=True, text=True, timeout=10)
    if created.returncode != 0:
        pytest.fail('CLI grant failed', pytrace=False)
    token = json.loads(credential.read_text())['capability']
    grants.tokens['cli-grant'] = token
    no_secret(created.stdout + created.stderr, [token])
    assert json.loads(created.stdout)['ok']
    refused = subprocess.run([*command, 'serve', '--task-id', 'cli-grant'], capture_output=True, text=True, timeout=10)
    no_secret(refused.stdout + refused.stderr, [token])
    assert refused.returncode != 0 and refused.stdout == ''
    event = grants.event('cli-grant')
    receipt, checksum = grants.receipt()
    accepted = subprocess.run([*command, 'ack', '--task-id', 'cli-grant', '--cursor', str(event['cursor']),
                               '--receipt-file', str(receipt), '--expected-sha256', checksum, '--revoke'],
                              capture_output=True, text=True, timeout=10)
    no_secret(accepted.stdout + accepted.stderr, [token])
    assert accepted.returncode == 0 and json.loads(accepted.stdout)['host_received']
    assert grants.store.task('cli-grant', active=False)['revoked']


def test_raw_stdio_malformed_request_does_not_log_bearer(grants):
    grants.grant()
    token = grants.tokens['grant-a']
    with tempfile.TemporaryFile(mode='w+') as log:
        process = subprocess.Popen([sys.executable, '-m', 'gemini_workspace_mcp', '--state-dir',
                                    str(grants.store.directory), 'serve'], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=log, text=True, bufsize=1)
        try:
            process.stdin.write(json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
                'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'private-probe', 'version': '1'}}}) + '\n')
            process.stdin.flush()
            ready, _, _ = select.select([process.stdout], [], [], 10)
            assert ready
            no_secret(process.stdout.readline(), [token])
            process.stdin.write('{broken request ' + token + '\n')
            process.stdin.flush()
            process.stdin.close()
            process.wait(timeout=10)
            no_secret(process.stdout.read(), [token])
            log.seek(0)
            no_secret(log.read(), [token])
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            process.stdout.close()


def test_cli_argument_validation_does_not_echo_misplaced_capability(grants):
    grants.grant()
    token = grants.tokens['grant-a']
    command = [sys.executable, '-m', 'gemini_workspace_mcp', '--state-dir', str(grants.store.directory)]
    bad = subprocess.run([*command, 'ack', '--task-id', 'grant-a', '--cursor', token,
                          '--receipt-file', str(grants.receipts / 'missing.json'), '--expected-sha256', '0' * 64],
                         capture_output=True, text=True, timeout=10)
    no_secret(bad.stdout + bad.stderr, [token])
    assert bad.returncode != 0


async def test_stable_expired_grant_is_rejected_without_changing_connection(grants):
    from datetime import datetime, timezone
    grants.expiry = (datetime.now(timezone.utc) + timedelta(seconds=0.5)).isoformat()
    grants.grant('short-lived')
    grants.expiry = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
    grants.grant('long-lived')
    async with stable_session(grants) as (session, _):
        await asyncio.sleep(0.55)
        checked(await session.call_tool('task_info', auth(grants, 'short-lived')), grants, error=True)
        info = checked(await session.call_tool('task_info', auth(grants, 'long-lived')), grants)
        assert info['task_id'] == 'long-lived'


@pytest.mark.parametrize('identifier_kind', ['real_capability', 'synthetic_capability'])
@pytest.mark.parametrize('wire_encoding', ['plain', 'unicode_escaped'])
def test_raw_stdio_secret_request_ids_are_rejected_without_effect(grants, identifier_kind, wire_encoding):
    grants.grant()
    actual = grants.tokens['grant-a']
    secret_id = actual if identifier_kind == 'real_capability' else 'gwmcp_' + 'Z' * 43
    secrets = [actual, secret_id]
    with tempfile.TemporaryFile(mode='w+') as log:
        process = subprocess.Popen([sys.executable, '-m', 'gemini_workspace_mcp', '--state-dir',
                                    str(grants.store.directory), 'serve'], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=log, text=True, bufsize=1)
        def send(message, *, secret_identifier=False):
            wire = json.dumps(message)
            if secret_identifier and wire_encoding == 'unicode_escaped':
                escaped = ''.join('\\u%04x' % ord(character) for character in secret_id)
                wire = wire.replace(secret_id, escaped)
            process.stdin.write(wire + '\n')
            process.stdin.flush()
        def receive():
            ready, _, _ = select.select([process.stdout], [], [], 10)
            if not ready:
                pytest.fail('Raw stdio request timed out', pytrace=False)
            wire = process.stdout.readline()
            no_secret(wire, secrets)
            if not wire:
                pytest.fail('Raw stdio service exited before responding', pytrace=False)
            parsed = json.loads(wire)
            # Check decoded strings too, so escaped response data cannot hide a leak.
            no_secret(parsed, secrets)
            return parsed
        def rejected(message):
            if message.get('id') != '[REDACTED_CAPABILITY]' or 'error' not in message or 'result' in message:
                pytest.fail('Secret correlation ID was not replaced and rejected', pytrace=False)
        initialize = {'jsonrpc': '2.0', 'method': 'initialize', 'params': {
            'protocolVersion': '2025-11-25', 'capabilities': {},
            'clientInfo': {'name': 'secret-id-probe', 'version': '1'}}}
        try:
            send({**initialize, 'id': secret_id}, secret_identifier=True)
            rejected(receive())
            send({**initialize, 'id': 1})
            initialized = receive()
            assert initialized['id'] == 1 and initialized['result']['protocolVersion'] == '2025-11-25'
            send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            call = {'jsonrpc': '2.0', 'method': 'tools/call', 'params': {
                'name': 'workspace_write', 'arguments': {**auth(grants), 'root': 'work',
                                                        'path': 'secret-id-write.txt', 'content': 'safe payload'}}}
            send({**call, 'id': secret_id}, secret_identifier=True)
            rejected(receive())
            assert not (grants.roots['grant-a'] / 'secret-id-write.txt').exists()
            send({**call, 'id': 2})
            written = receive()
            assert written['id'] == 2 and not written['result'].get('isError', False)
            assert (grants.roots['grant-a'] / 'secret-id-write.txt').read_text() == 'safe payload'
            send({'jsonrpc': '2.0', 'id': 'ordinary-string-id', 'method': 'tools/call',
                  'params': {'name': 'task_info', 'arguments': auth(grants)}})
            info = receive()
            assert info['id'] == 'ordinary-string-id' and not info['result'].get('isError', False)
            process.stdin.close()
            process.wait(timeout=10)
            no_secret(process.stdout.read(), secrets)
            log.seek(0)
            no_secret(log.read(), secrets)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            process.stdout.close()
            log.seek(0)
            no_secret(log.read(), secrets)
