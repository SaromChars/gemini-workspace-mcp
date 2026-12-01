"""Real local SDK/proxy sessions with generated sockets; no UI, launchd, or models."""
import asyncio
import json
import os
import socket
import struct
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.shared.message import SessionMessage

from gemini_workspace_mcp import resident_transport as transport
from gemini_workspace_mcp.persistent import PrivateFastMCP
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.server import response

SECRET = 'gwmcp_' + 'A' * 43
PROXY = '''import asyncio,sys
from gemini_workspace_mcp.resident_transport import stdio_proxy
from gemini_workspace_mcp.policy import Fault
try:
    asyncio.run(stdio_proxy(sys.argv[1]))
except Fault as exc:
    sys.stderr.write(exc.code + "\\n")
    raise SystemExit(1)
'''


@pytest.fixture
def socket_path():
    with tempfile.TemporaryDirectory(prefix='gwmcp-r-', dir='/tmp') as value:
        root = Path(value).resolve()
        root.chmod(0o700)
        yield root / 'test.sock'


@asynccontextmanager
async def backend(path, factory, *, max_frame=transport.MAX_FRAME):
    connections = set()
    failures = []
    async def connection(reader, writer):
        task = asyncio.current_task()
        connections.add(task)
        try:
            await transport.serve_mcp_connection(reader, writer, factory(), max_frame=max_frame)
        except Exception as exc:
            failures.append(type(exc).__name__)
        finally:
            connections.discard(task)
    server = await asyncio.start_unix_server(connection, str(path), limit=transport.MAX_FRAME + 1)
    path.chmod(0o600)
    try:
        yield SimpleNamespace(server=server, connections=connections, failures=failures)
    finally:
        server.close()
        await server.wait_closed()
        for task in list(connections): task.cancel()
        if connections: await asyncio.gather(*list(connections), return_exceptions=True)


@asynccontextmanager
async def sdk_client(path):
    reader, writer = await asyncio.open_unix_connection(str(path), limit=transport.MAX_FRAME + 1)
    incoming_send, incoming_receive = anyio.create_memory_object_stream(0)
    outgoing_send, outgoing_receive = anyio.create_memory_object_stream(0)
    async def incoming():
        async for frame in transport._frames(reader, transport.MAX_FRAME):
            await incoming_send.send(SessionMessage(types.JSONRPCMessage.model_validate_json(frame)))
    async def outgoing():
        async for msg in outgoing_receive:
            writer.write(msg.message.model_dump_json(by_alias=True, exclude_none=True).encode() + b'\n')
            await writer.drain()
    try:
        async with incoming_send, incoming_receive, outgoing_send, outgoing_receive:
            async with anyio.create_task_group() as group:
                group.start_soon(incoming)
                group.start_soon(outgoing)
                async with ClientSession(incoming_receive, outgoing_send,
                                         read_timeout_seconds=timedelta(seconds=3)) as session:
                    yield session, writer
                group.cancel_scope.cancel()
    finally:
        await transport._close_writer(writer)


def echo_server():
    server = PrivateFastMCP('resident-test')
    @server.tool()
    async def echo(value: str):
        return response({'ok': True, 'value': value})
    return server


async def raw_initialize(reader, writer):
    writer.write(json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                             'params': {'protocolVersion': '2025-11-25', 'capabilities': {},
                                        'clientInfo': {'name': 'test', 'version': '1'}}}).encode() + b'\n')
    await writer.drain()
    result = json.loads(await asyncio.wait_for(reader.readline(), 2))
    assert result['id'] == 1 and 'result' in result
    writer.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
    await writer.drain()


async def test_real_sdk_independent_sessions_and_large_frame(socket_path):
    async with backend(socket_path, echo_server) as running:
        async with sdk_client(socket_path) as (first, _), sdk_client(socket_path) as (second, _):
            await first.initialize()
            await second.initialize()
            assert [item.name for item in (await first.list_tools()).tools] == ['echo']
            payload = 'large generated value ' * 10000
            results = await asyncio.gather(first.call_tool('echo', {'value': payload}), second.call_tool('echo', {'value': 'second'}))
            assert results[0].structuredContent['value'] == payload
            assert results[1].structuredContent['value'] == 'second'
        assert not running.failures


async def test_session_initialization_is_not_shared(socket_path):
    async with backend(socket_path, echo_server):
        async with sdk_client(socket_path) as (first, _):
            await first.initialize()
            reader, writer = await asyncio.open_unix_connection(str(socket_path))
            writer.write(b'{"jsonrpc":"2.0","id":9,"method":"tools/list"}\n')
            await writer.drain()
            message = json.loads(await asyncio.wait_for(reader.readline(), 2))
            assert 'error' in message and message['id'] == 9
            await transport._close_writer(writer)
            assert len((await first.list_tools()).tools) == 1


async def test_disconnect_cancels_only_that_session_rpc(socket_path):
    started, cancelled = asyncio.Event(), asyncio.Event()
    def factory():
        server = echo_server()
        @server.tool()
        async def waiting():
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
            return response({'ok': True})
        return server
    async with backend(socket_path, factory) as running:
        reader, writer = await asyncio.open_unix_connection(str(socket_path))
        await raw_initialize(reader, writer)
        writer.write(b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"waiting","arguments":{}}}\n')
        await writer.drain()
        await asyncio.wait_for(started.wait(), 2)
        await transport._close_writer(writer)
        await asyncio.wait_for(cancelled.wait(), 2)
        async with sdk_client(socket_path) as (client, _):
            await client.initialize()
            result = await client.call_tool('echo', {'value': 'still available'})
            assert result.structuredContent['value'] == 'still available'
        assert not running.failures


async def test_status_probe_without_initialize_closes_quietly(socket_path):
    async with backend(socket_path, echo_server) as running:
        _, writer = await asyncio.open_unix_connection(str(socket_path))
        await transport._close_writer(writer)
        await asyncio.sleep(.02)
        assert not running.connections and not running.failures


async def test_secret_request_id_does_not_execute_and_output_is_redacted(socket_path):
    calls = []
    def factory():
        server = echo_server()
        @server.tool()
        async def effect():
            calls.append(True)
            return response({'ok': True})
        @server.tool()
        async def secret_result():
            return response({'ok': True, 'value': SECRET})
        return server
    async with backend(socket_path, factory):
        reader, writer = await asyncio.open_unix_connection(str(socket_path))
        await raw_initialize(reader, writer)
        request = {'jsonrpc': '2.0', 'id': SECRET, 'method': 'tools/call',
                   'params': {'name': 'effect', 'arguments': {}}}
        writer.write(json.dumps(request).encode() + b'\n')
        await writer.drain()
        raw = await asyncio.wait_for(reader.readline(), 2)
        assert SECRET.encode() not in raw
        assert json.loads(raw)['id'] == transport.RESERVED_ID
        assert calls == []
        await transport._close_writer(writer)
        async with sdk_client(socket_path) as (client, _):
            await client.initialize()
            result = await client.call_tool('secret_result', {})
            assert SECRET not in result.model_dump_json()
            assert result.structuredContent['secrets_redacted'] is True


async def test_malformed_payload_produces_only_fixed_error(socket_path, caplog):
    async with backend(socket_path, echo_server):
        reader, writer = await asyncio.open_unix_connection(str(socket_path))
        await raw_initialize(reader, writer)
        writer.write(('{"secret":"' + SECRET + '",broken}\n').encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.readline(), 2)
        assert SECRET.encode() not in raw
        assert 'Internal Server Error' in raw.decode()
        assert SECRET not in caplog.text
        await transport._close_writer(writer)


async def test_oversized_frame_disconnect_does_not_kill_listener(socket_path):
    async with backend(socket_path, echo_server, max_frame=64) as running:
        reader, writer = await asyncio.open_unix_connection(str(socket_path))
        writer.write(b'x' * 65 + b'\n')
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), 2) == b''
        await transport._close_writer(writer)
        _, another = await asyncio.open_unix_connection(str(socket_path))
        await transport._close_writer(another)
        assert running.server.is_serving() and not running.failures


@pytest.mark.parametrize('chunks,maximum,expected', [([b'a\nb', b'c\n'], 2, [b'a', b'bc']), ([b'\n'], 1, [b''])])
async def test_fragmented_frames(chunks, maximum, expected):
    reader = asyncio.StreamReader()
    for chunk in chunks: reader.feed_data(chunk)
    reader.feed_eof()
    assert [frame async for frame in transport._frames(reader, maximum)] == expected


@pytest.mark.parametrize('data,code', [(b'no-newline', 'resident_incomplete_frame'), (b'12345\n', 'resident_frame_too_large')])
async def test_bad_frame_boundaries(data, code):
    reader = asyncio.StreamReader(); reader.feed_data(data); reader.feed_eof()
    with pytest.raises(Fault) as caught:
        _ = [frame async for frame in transport._frames(reader, 20 if code.endswith('incomplete_frame') else 4)]
    assert caught.value.code == code


def test_peer_uid_getpeereid_and_foreign_refusal():
    peer = SimpleNamespace(getpeereid=lambda: (os.getuid(), os.getgid()))
    writer = SimpleNamespace(get_extra_info=lambda name: peer)
    assert transport.check_peer_uid(writer) == os.getuid()
    peer.getpeereid = lambda: (os.getuid() + 1, os.getgid())
    with pytest.raises(Fault) as caught: transport.check_peer_uid(writer)
    assert caught.value.code == 'resident_peer_denied'


@pytest.mark.parametrize('platform', ['darwin', 'linux'])
def test_peer_uid_platform_fallbacks(platform, monkeypatch):
    monkeypatch.setattr(transport.sys, 'platform', platform)
    if platform == 'darwin':
        payload = struct.pack('=IIh', 0, os.getuid(), 1) + bytes(66)
    else:
        monkeypatch.setattr(transport.socket, 'SO_PEERCRED', 17, raising=False)
        payload = struct.pack('3i', os.getpid(), os.getuid(), os.getgid())
    peer = SimpleNamespace(getsockopt=lambda *args: payload)
    assert transport.check_peer_uid(SimpleNamespace(get_extra_info=lambda _: peer)) == os.getuid()
    peer.getsockopt = lambda *args: b''
    with pytest.raises(Fault): transport.check_peer_uid(SimpleNamespace(get_extra_info=lambda _: peer))


async def test_real_sdk_through_stdio_proxy(socket_path):
    async with backend(socket_path, echo_server):
        parameters = StdioServerParameters(command=sys.executable, args=['-c', PROXY, str(socket_path)])
        async with stdio_client(parameters) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=3)) as client:
                await client.initialize()
                result = await client.call_tool('echo', {'value': 'through proxy'})
                assert result.structuredContent['value'] == 'through proxy'


async def proxy_process(path):
    return await asyncio.create_subprocess_exec(sys.executable, '-c', PROXY, str(path),
                                               stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                               stderr=asyncio.subprocess.PIPE)


async def test_backend_disconnect_exits_proxy_with_stdin_still_open(socket_path):
    connected, disconnect_now = asyncio.Event(), asyncio.Event()
    async def disconnect(reader, writer):
        connected.set()
        await disconnect_now.wait()
        await transport._close_writer(writer)
    server = await asyncio.start_unix_server(disconnect, str(socket_path))
    socket_path.chmod(0o600)
    try:
        proc = await proxy_process(socket_path)
        await asyncio.wait_for(connected.wait(), 2)
        assert proc.stdin is not None and not proc.stdin.is_closing()
        disconnect_now.set()
        # The caller never closes stdin to make the proxy exit. asyncio may
        # close its subprocess pipe after observing process termination.
        await asyncio.wait_for(proc.wait(), 3)
        assert await proc.stdout.read() == b''
        assert proc.returncode == 0
        proc.stdin.close()
    finally:
        disconnect_now.set()
        server.close(); await server.wait_closed()


async def test_stdin_eof_does_not_wait_forever_for_backend(socket_path):
    peers = []
    async def ignore_eof(reader, writer):
        peers.append(writer)
    server = await asyncio.start_unix_server(ignore_eof, str(socket_path))
    socket_path.chmod(0o600)
    try:
        proc = await proxy_process(socket_path)
        proc.stdin.close()
        await asyncio.wait_for(proc.wait(), 3)
        assert proc.returncode == 0 and await proc.stdout.read() == b''
    finally:
        for writer in peers: await transport._close_writer(writer)
        server.close(); await server.wait_closed()


@pytest.mark.parametrize('kind', ['missing', 'regular', 'unsafe_socket'])
async def test_proxy_unavailable_has_no_protocol_stdout(socket_path, kind):
    server = None
    if kind == 'regular': socket_path.write_text('not a socket'); socket_path.chmod(0o600)
    if kind == 'unsafe_socket':
        server = await asyncio.start_unix_server(lambda r, w: w.close(), str(socket_path))
        socket_path.chmod(0o666)
    try:
        proc = await proxy_process(socket_path)
        stdout, stderr = await asyncio.wait_for(proc.communicate(), 3)
        assert proc.returncode != 0 and stdout == b'' and stderr
        assert SECRET.encode() not in stderr
    finally:
        if server is not None: server.close(); await server.wait_closed()


async def test_proxy_refuses_socket_inode_changed_during_connect(socket_path, monkeypatch):
    from gemini_workspace_mcp import resident_config
    original = resident_config.checked_socket_path
    checks = []
    replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    def checked(path, *, existing):
        checks.append(str(path))
        if len(checks) == 2:
            socket_path.unlink()
            replacement.bind(str(socket_path))
            socket_path.chmod(0o600)
        return original(path, existing=existing)
    monkeypatch.setattr(resident_config, 'checked_socket_path', checked)
    async with backend(socket_path, echo_server):
        try:
            with pytest.raises(Fault) as caught:
                await transport.stdio_proxy(str(socket_path))
            assert caught.value.code == 'resident_socket_changed'
            assert checks == [str(socket_path), str(socket_path)]
        finally:
            replacement.close()
