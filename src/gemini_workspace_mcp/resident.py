"""One owner-only resident backend, independent SDK sessions, no automatic dispatch."""
import asyncio
import errno
import json
import os
import re
import signal
import socket
import stat
import struct
import sys
import time
import uuid
from pathlib import Path

from .capabilities import CredentialFile
from .host_control import HostController
from .host_policy import HostPolicy
from .host_server import create_host_server, exclusive_host
from .native_helper import NativeHelper
from .persistent import create_persistent_server
from .policy import Fault
from .prompts import read_text_file
from .resident_config import checked_socket_path, load_daemon_config
from .resident_transport import check_peer_uid, serve_mcp_connection
from .store import Store, overlap

MAX_CLIENTS = 32


def _event(code):
    # Never serialize an exception, RPC, input argument or task payload here.
    sys.stderr.write(json.dumps({'event': code}) + '\n')
    sys.stderr.flush()


def _status_file(state_dir):
    return Path(state_dir) / 'daemon-status.json'


def _write_status(store, record):
    temporary = store.directory / ('daemon-status-' + uuid.uuid4().hex + '.tmp')
    output = CredentialFile(temporary)
    try:
        output.write(record)
    finally:
        output.close()
    target = _status_file(store.directory)
    if os.path.lexists(target):
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            temporary.unlink()
            raise Fault('invalid_daemon_status', 'resident status file is unsafe')
    os.replace(temporary, target)
    fd = os.open(store.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


async def _probe(path, expected_pid):
    """Connect and immediately EOF: no MCP initialization, tools or recovery."""
    try:
        endpoint = checked_socket_path(path, existing=True)
        before = endpoint.lstat()
        reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(endpoint)), 0.5)
        try:
            check_peer_uid(writer)
            peer = writer.get_extra_info('socket')
            if sys.platform == 'darwin':
                # sys/un.h: SOL_LOCAL=0, LOCAL_PEERPID=0x002.
                actual_pid = struct.unpack('=i', peer.getsockopt(0, 0x002, 4))[0]
            elif sys.platform.startswith('linux'):
                actual_pid = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
            else:
                return False
            after = endpoint.lstat()
            return actual_pid == expected_pid and (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
        finally:
            writer.close()
            await writer.wait_closed()
    except (Fault, OSError, asyncio.TimeoutError, struct.error, AttributeError):
        return False


async def status(state_dir):
    result = {'status': 'down', 'pid': None, 'instance_id': None,
              'worker_reachable': False, 'host_reachable': False,
              'native_helper_accessibility': 'not_checked'}
    try:
        config = load_daemon_config(state_dir)
        if config is None:
            return result
        record = json.loads(read_text_file(_status_file(state_dir), 16384, private=True))
        if (not isinstance(record, dict) or type(record.get('pid')) is not int or record['pid'] <= 0
                or not isinstance(record.get('instance_id'), str) or re.fullmatch('[0-9a-f]{32}', record['instance_id']) is None):
            raise ValueError()
        try:
            os.kill(record['pid'], 0)  # Existence probe only; never signal the process.
        except ProcessLookupError:
            return {**result, 'pid': record['pid'], 'instance_id': record['instance_id']}
        worker, host = await asyncio.gather(_probe(config['worker_socket'], record['pid']),
                                          _probe(config['host_socket'], record['pid']))
        return {**result, 'status': 'ready' if record.get('status') == 'ready' and worker and host else 'down',
                'pid': record['pid'], 'instance_id': record['instance_id'],
                'worker_reachable': worker, 'host_reachable': host}
    except FileNotFoundError:
        return result
    except (Fault, OSError, ValueError, TypeError):
        return {**result, 'status': 'invalid'}


async def _bind(path):
    raw = Path(path)
    if os.path.lexists(raw):
        endpoint = checked_socket_path(raw, existing=True)
        info = endpoint.lstat()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(endpoint)), 0.5)
        except OSError as exc:
            if exc.errno != errno.ECONNREFUSED:
                raise Fault('daemon_socket_unavailable', 'resident endpoint cannot be safely reclaimed') from None
        except asyncio.TimeoutError:
            raise Fault('daemon_socket_in_use', 'resident endpoint may still be active') from None
        else:
            writer.close()
            await writer.wait_closed()
            raise Fault('daemon_socket_in_use', 'resident endpoint is already active')
        current = endpoint.lstat()
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise Fault('daemon_socket_changed', 'resident endpoint changed before reclamation')
        endpoint.unlink()
    endpoint = checked_socket_path(raw, existing=False)
    # Supplying an already bound socket avoids asyncio's automatic path unlink.
    channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    created_identity = None
    try:
        previous = os.umask(0o177)
        try:
            channel.bind(str(endpoint))
        finally:
            os.umask(previous)
        created = endpoint.lstat()
        created_identity = (created.st_dev, created.st_ino)
        os.chmod(endpoint, 0o600)
        channel.listen(32)
        channel.setblocking(False)
        info = endpoint.lstat()
        return channel, endpoint, (info.st_dev, info.st_ino)
    except BaseException:
        channel.close()
        if created_identity:
            try:
                current = endpoint.lstat()
                if stat.S_ISSOCK(current.st_mode) and (current.st_dev, current.st_ino) == created_identity:
                    endpoint.unlink()
            except OSError:
                pass
        raise


def _validate_layout(store, policy, config):
    worker, host = Path(config['worker_socket']), Path(config['host_socket'])
    if worker.parent != store.directory.parent / 'run':
        raise Fault('invalid_daemon_config', 'worker socket must be in the dedicated BASE run directory')
    private = Path(policy.private_dir)
    if host.parent != private and private not in host.parent.parents:
        raise Fault('invalid_daemon_config', 'host socket must be in the private host directory')
    for allowed in policy.allowed_roots.values():
        if any(overlap(Path(allowed['path']), directory) for directory in (worker.parent, host.parent)):
            raise Fault('invalid_daemon_config', 'resident endpoints cannot overlap allowed workspaces')


async def serve_daemon(store, policy, config, *, helper=None, stop_event=None):
    """Caller holds exclusive_host. Tests can inject a helper without touching native UI."""
    _validate_layout(store, policy, config)
    controller = None
    instance = uuid.uuid4().hex
    state = {'status': 'starting', 'pid': os.getpid(), 'instance_id': instance,
             'started_at_unix': time.time(), 'native_helper_accessibility': 'not_checked'}
    stop = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()
    signals = []
    if stop_event is None:
        for name in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(name, stop.set)
            signals.append(name)
    servers, channels, clients = [], [], set()

    async def session(reader, writer, endpoint):
        task = asyncio.current_task()
        clients.add(task)
        try:
            check_peer_uid(writer)
            if len(clients) > MAX_CLIENTS:
                return
            factory = create_persistent_server(store) if endpoint == 'worker' else create_host_server(controller)
            await serve_mcp_connection(reader, writer, factory)
        except asyncio.CancelledError:
            raise
        except Exception:
            _event('resident_session_closed')
        finally:
            clients.discard(task)
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass

    dispatcher_task = None
    try:
        for name in ('worker', 'host'):
            channel, path, identity = await _bind(config[name + '_socket'])
            channels.append((channel, path, identity))
        # Endpoint refusal must not perform host recovery writes. Only one owner
        # reaches this point, with both endpoints claimed and exclusive_host held.
        controller = HostController(store, policy, helper if helper is not None else NativeHelper(policy))
        dispatcher_task = None
        if getattr(policy, 'enable_background_dispatcher', True):
            dispatcher_task = asyncio.create_task(controller.run_dispatcher(stop))
        for name, (channel, _, _) in zip(('worker', 'host'), channels):
            def accepted(reader, writer, endpoint=name):
                return asyncio.create_task(session(reader, writer, endpoint))
            servers.append(await asyncio.start_unix_server(accepted, sock=channel, limit=8 * 1024 * 1024 + 1))
        _write_status(store, {**state, 'status': 'ready'})
        _event('resident_ready')
        await stop.wait()
    finally:
        if dispatcher_task is not None:
            dispatcher_task.cancel()
            try:
                await dispatcher_task
            except (asyncio.CancelledError, Exception):
                pass
        for server in servers:
            server.close()
        for server in servers:
            await server.wait_closed()
        for task in list(clients):
            task.cancel()
        if clients:
            await asyncio.gather(*list(clients), return_exceptions=True)
        for channel, path, identity in channels:
            channel.close()
            try:
                current = path.lstat()
                if stat.S_ISSOCK(current.st_mode) and (current.st_dev, current.st_ino) == identity:
                    path.unlink()
            except FileNotFoundError:
                pass
        for name in signals:
            loop.remove_signal_handler(name)
        _write_status(store, {**state, 'status': 'down'})
        _event('resident_stopped')


def run(state_dir):
    config = load_daemon_config(state_dir)
    if config is None:
        raise Fault('daemon_not_configured', 'resident mode requires the fixed daemon configuration')
    store = Store(state_dir)
    with exclusive_host(store):
        policy = HostPolicy.load(config['policy_file'], store)
        try:
            asyncio.run(serve_daemon(store, policy, config))
        except (Fault, OSError):
            raise
        except Exception:
            raise Fault('daemon_failed', 'resident backend stopped unexpectedly') from None
