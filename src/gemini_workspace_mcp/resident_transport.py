"""Private newline MCP sessions over owner-only Unix sockets and stdio proxies."""
import asyncio
import json
import logging
import os
import socket
import struct
import sys
from contextlib import suppress

import anyio
from mcp import types
from mcp.shared.message import SessionMessage

from .capabilities import contains_secret, redact
from .policy import Fault
from .diagnostics import TraceSession, fault_code

MAX_FRAME = 8 * 1024 * 1024
RESERVED_ID = '[REDACTED_CAPABILITY]'


def _fault(code):
    return Fault(code, 'resident MCP transport is unavailable or invalid')


def _frame_limit(value):
    if type(value) is not int or not 1 <= value <= MAX_FRAME:
        raise _fault('resident_invalid_frame_limit')
    return value


def check_peer_uid(writer):
    """Return the Unix peer UID, refusing unavailable or foreign credentials."""
    peer = writer.get_extra_info('socket')
    if peer is None:
        raise _fault('resident_peer_unverified')
    try:
        getpeereid = getattr(peer, 'getpeereid', None)
        if callable(getpeereid):
            uid, _ = getpeereid()
        elif sys.platform == 'darwin':
            # Darwin xucred: version:uint32, uid:uint32, ngroups:int16,
            # padding, groups[16]. SOL_LOCAL=0, LOCAL_PEERCRED=1.
            raw = peer.getsockopt(getattr(socket, 'SOL_LOCAL', 0), getattr(socket, 'LOCAL_PEERCRED', 1), 76)
            if len(raw) < 12:
                raise ValueError()
            version, uid, groups = struct.unpack_from('=IIh', raw)
            if version != 0 or not 0 <= groups <= 16:
                raise ValueError()
        elif sys.platform.startswith('linux'):
            raw = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
            pid, uid, gid = struct.unpack('3i', raw)
            if pid <= 0 or uid < 0 or gid < 0:
                raise ValueError()
        else:
            raise ValueError()
    except (OSError, AttributeError, TypeError, ValueError, struct.error):
        raise _fault('resident_peer_unverified') from None
    if type(uid) is not int or uid != os.getuid():
        raise _fault('resident_peer_denied')
    return uid


async def _frames(reader, maximum):
    """Read bounded complete frames without relying on StreamReader's line limit."""
    pending = bytearray()
    while True:
        chunk = await reader.read(min(65536, maximum + 1))
        if not chunk:
            if pending:
                raise _fault('resident_incomplete_frame')
            return
        pending.extend(chunk)
        while True:
            position = pending.find(b'\n')
            if position < 0:
                if len(pending) > maximum:
                    raise _fault('resident_frame_too_large')
                break
            if position > maximum:
                raise _fault('resident_frame_too_large')
            frame = bytes(pending[:position])
            del pending[:position + 1]
            yield frame


def _decode(frame):
    # Never propagate decoder/Pydantic exceptions containing input values.
    try:
        payload = json.loads(frame)
        if isinstance(payload, dict) and (contains_secret(payload.get('id')) or payload.get('id') == RESERVED_ID):
            payload = {'jsonrpc': '2.0', 'id': RESERVED_ID, 'method': 'invalid_secret_request_id'}
        return SessionMessage(types.JSONRPCMessage.model_validate(payload))
    except Exception:
        return ValueError('invalid MCP frame')


async def _close_writer(writer):
    writer.close()
    with suppress(OSError, ConnectionError, RuntimeError, NotImplementedError, asyncio.TimeoutError, asyncio.CancelledError):
        await asyncio.wait_for(writer.wait_closed(), 1.0)


async def serve_mcp_connection(reader, writer, server, *, max_frame=MAX_FRAME):
    """One independent SDK session; EOF cancels only this session's pending RPCs."""
    maximum = _frame_limit(max_frame)
    trace = server._safe_trace = TraceSession('backend')
    terminal_fault = 'ok'
    # The SDK can log original request payloads before our safe tool handler.
    # This dedicated resident process must never emit those request logs.
    logging.disable(logging.CRITICAL)
    try:
        check_peer_uid(writer)
        incoming_send, incoming_receive = anyio.create_memory_object_stream(0)
        outgoing_send, outgoing_receive = anyio.create_memory_object_stream(0)
        async with incoming_send, incoming_receive, outgoing_send, outgoing_receive:
            async with anyio.create_task_group() as group:
                async def run_session():
                    try:
                        await server._mcp_server.run(incoming_receive, outgoing_send,
                                                    server._mcp_server.create_initialization_options())
                    finally:
                        group.cancel_scope.cancel()

                async def write_frames():
                    try:
                        async for message in outgoing_receive:
                            value = redact(message.message.model_dump_json(by_alias=True, exclude_none=True))
                            raw = value.encode('utf-8')
                            if len(raw) > maximum:
                                raise _fault('resident_frame_too_large')
                            writer.write(raw + b'\n')
                            await writer.drain()
                            trace.sent(raw)
                    finally:
                        group.cancel_scope.cancel()

                group.start_soon(run_session)
                group.start_soon(write_frames)
                try:
                    async for frame in _frames(reader, maximum):
                        trace.received(frame)
                        await incoming_send.send(_decode(frame))
                    trace.transport('input_eof')
                finally:
                    group.cancel_scope.cancel()
    except asyncio.CancelledError:
        terminal_fault = 'cancelled'
        raise
    except Exception as exc:
        # Per-client protocol/disconnect errors must neither leak payloads nor
        # terminate the shared backend. The backend retains lifecycle evidence.
        terminal_fault = fault_code(exc)
    finally:
        trace.transport('session_closed', terminal_fault)
        await _close_writer(writer)


class _PipeWriterProtocol(asyncio.streams.FlowControlMixin):
    def __init__(self, loop):
        super().__init__(loop=loop)
        self.closed = loop.create_future()

    def connection_lost(self, exc):
        super().connection_lost(exc)
        if not self.closed.done():
            if exc is None:
                self.closed.set_result(None)
            else:
                self.closed.set_exception(exc)

    def _get_close_waiter(self, stream):
        return self.closed


async def _stdio_streams(maximum):
    """Use cancellable pipe transports, not blocking executor stdin reads."""
    loop = asyncio.get_running_loop()
    input_pipe = os.fdopen(os.dup(sys.stdin.buffer.fileno()), 'rb', buffering=0)
    output_pipe = os.fdopen(os.dup(sys.stdout.buffer.fileno()), 'wb', buffering=0)
    input_transport = None
    try:
        reader = asyncio.StreamReader(limit=maximum + 1)
        input_transport, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), input_pipe)
        protocol = _PipeWriterProtocol(loop)
        transport, _ = await loop.connect_write_pipe(lambda: protocol, output_pipe)
        return reader, asyncio.StreamWriter(transport, protocol, None, loop), input_transport
    except BaseException:
        if input_transport is not None:
            input_transport.close()
        else:
            input_pipe.close()
        output_pipe.close()
        raise


async def stdio_proxy(endpoint, *, max_frame=MAX_FRAME):
    """Bridge the selected endpoint only; never open policy or another socket."""
    from .resident_config import checked_socket_path
    maximum = _frame_limit(max_frame)
    trace = TraceSession('proxy')
    terminal_fault = 'ok'
    bridge_started = False
    stream_writer = None
    output_writer = None
    input_transport = None
    tasks = []
    try:
        path = checked_socket_path(endpoint, existing=True)
        before = path.lstat()
        reader, stream_writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(path), limit=maximum + 1), 5.0)
        verified = checked_socket_path(path, existing=True)
        after = verified.lstat()
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise _fault('resident_socket_changed')
        check_peer_uid(stream_writer)
        input_reader, output_writer, input_transport = await _stdio_streams(maximum)
        bridge_started = True

        async def upload():
            async for frame in _frames(input_reader, maximum):
                trace.received(frame)
                stream_writer.write(frame + b'\n')
                await stream_writer.drain()
                trace.forwarded(frame)
            trace.transport('input_eof')
            if stream_writer.can_write_eof():
                stream_writer.write_eof()
                await stream_writer.drain()

        async def download():
            async for frame in _frames(reader, maximum):
                try:
                    # The proxy never copies a backend banner or diagnostic into
                    # protocol stdout, and adds a final credential-redaction layer.
                    message = types.JSONRPCMessage.model_validate_json(frame)
                    value = redact(message.model_dump_json(by_alias=True, exclude_none=True)).encode('utf-8')
                except Exception:
                    raise _fault('resident_invalid_response') from None
                if len(value) > maximum:
                    raise _fault('resident_frame_too_large')
                trace.response_received(value)
                output_writer.write(value + b'\n')
                await output_writer.drain()
                trace.sent(value)
            trace.transport('output_eof')

        up = asyncio.create_task(upload())
        down = asyncio.create_task(download())
        tasks = [up, down]
        finished, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in finished:
            task.result()
        if up in finished and not down.done():
            # EOF is a disconnect, but give the other direction a bounded chance
            # to drain before terminating a peer that ignores the half-close.
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(down, 1.0)
    except Fault as exc:
        terminal_fault = fault_code(exc)
        raise
    except asyncio.CancelledError:
        terminal_fault = 'cancelled'
        raise
    except (OSError, ValueError, TypeError, RuntimeError, asyncio.TimeoutError) as exc:
        terminal_fault = fault_code(exc)
        raise _fault('resident_proxy_unavailable') from None
    finally:
        # Preserve the CLI's single JSON failure when no MCP bridge ever opened.
        if bridge_started:
            trace.transport('session_closed', terminal_fault)
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if input_transport is not None:
            input_transport.close()
        if output_writer is not None:
            await _close_writer(output_writer)
        if stream_writer is not None:
            await _close_writer(stream_writer)
