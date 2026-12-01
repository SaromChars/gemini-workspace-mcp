"""Resident socket ownership and cleanup; no actual LaunchAgent or UI."""
import asyncio
import json
import os
import socket
import stat
import tempfile
import shutil
from pathlib import Path

import pytest

from gemini_workspace_mcp.host_server import exclusive_host
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.resident import _bind, serve_daemon
from gemini_workspace_mcp.store import Store
from .test_host_control import FakePolicy, FakeHelper


@pytest.fixture
def short_path():
    path = Path(tempfile.mkdtemp(prefix="gwl-", dir="/private/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path)


async def test_fresh_and_stale_owner_socket_reclaimed(short_path):
    tmp_path = short_path
    folder = tmp_path / 'run'; folder.mkdir(mode=0o700)
    path = folder / 'w.sock'
    sock, endpoint, _ = await _bind(path)
    assert stat.S_IMODE(endpoint.stat().st_mode) == 0o600
    sock.close()  # Crash-like stale inode remains.
    replacement, _, _ = await _bind(path)
    replacement.close()
    path.unlink()


async def test_live_socket_never_unlinked(short_path):
    tmp_path = short_path
    folder = tmp_path / 'run'; folder.mkdir(mode=0o700)
    path = folder / 'w.sock'
    original, _, identity = await _bind(path)
    try:
        with pytest.raises(Fault) as caught:
            await _bind(path)
        assert caught.value.code == 'daemon_socket_in_use'
        info = path.lstat()
        assert (info.st_dev, info.st_ino) == identity
    finally:
        original.close()
        path.unlink()


@pytest.mark.parametrize('kind', ['regular', 'symlink', 'fifo', 'directory', 'public_socket'])
async def test_unknown_endpoint_is_preserved(short_path, kind):
    tmp_path = short_path
    folder = tmp_path / 'run'; folder.mkdir(mode=0o700)
    path = folder / 'w.sock'
    channel = None
    if kind == 'regular': path.write_text('must remain')
    if kind == 'symlink': path.symlink_to(folder / 'not-present')
    if kind == 'fifo': os.mkfifo(path)
    if kind == 'directory': path.mkdir()
    if kind == 'public_socket':
        channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        channel.bind(str(path)); path.chmod(0o666)
    before = path.lstat()
    try:
        with pytest.raises(Fault): await _bind(path)
        after = path.lstat()
        assert (before.st_dev, before.st_ino, before.st_mode) == (after.st_dev, after.st_ino, after.st_mode)
    finally:
        if channel: channel.close()


async def test_shutdown_removes_only_own_socket_inodes(short_path):
    tmp_path = short_path
    store = Store(tmp_path / 'control')
    policy = FakePolicy(tmp_path)
    policy.allowed_roots = {'work': {'path': str(policy.root)}}
    worker_run = tmp_path / 'run'; worker_run.mkdir(mode=0o700)
    host_run = policy.private_dir / 'run'; host_run.mkdir(mode=0o700)
    worker, host = worker_run / 'w.sock', host_run / 'h.sock'
    config = {'worker_socket': str(worker), 'host_socket': str(host)}
    stop = asyncio.Event()
    with exclusive_host(store):
        running = asyncio.create_task(serve_daemon(store, policy, config, helper=FakeHelper(), stop_event=stop))
        for _ in range(100):
            if worker.exists() and host.exists(): break
            if running.done(): await running
            await asyncio.sleep(.01)
        assert worker.exists() and host.exists()
        worker.unlink()
        worker.write_text('external replacement stays')
        stop.set()
        await asyncio.wait_for(running, 3)
    assert worker.read_text() == 'external replacement stays'
    assert not host.exists()
    record = json.loads((store.directory / 'daemon-status.json').read_text())
    assert record['status'] == 'down' and record['native_helper_accessibility'] == 'not_checked'


async def test_bind_failure_removes_only_created_socket(short_path, monkeypatch):
    folder = short_path / 'run'; folder.mkdir(mode=0o700)
    path = folder / 'w.sock'
    def refused(*args, **kwargs):
        raise OSError('generated chmod failure')
    monkeypatch.setattr('gemini_workspace_mcp.resident.os.chmod', refused)
    with pytest.raises(OSError): await _bind(path)
    assert not path.exists()


async def test_probe_requires_endpoint_peer_pid(short_path):
    from gemini_workspace_mcp.resident import _probe
    folder = short_path / 'run'; folder.mkdir(mode=0o700)
    path = folder / 'w.sock'
    original, _, _ = await _bind(path)
    try:
        assert await _probe(path, os.getpid())
        assert not await _probe(path, os.getpid() + 10000)
    finally:
        original.close(); path.unlink()
