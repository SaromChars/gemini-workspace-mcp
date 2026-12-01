"""Resident configuration and offline LaunchAgent tests use only generated files."""
import json
import os
import plistlib
import socket
import stat
import sys
import tempfile
from pathlib import Path

import pytest

from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.resident_config import load_daemon_config, checked_socket_path
from gemini_workspace_mcp.resident_manage import generate_launchagent


@pytest.fixture
def resident():
    with tempfile.TemporaryDirectory(prefix='gwresident-', dir='/private/tmp' if sys.platform == 'darwin' else None) as name:
        base = Path(name); base.chmod(0o700)
        control = base / 'control'; control.mkdir(mode=0o700)
        worker = base / 'worker'; worker.mkdir(mode=0o700)
        host = base / 'host-private'; host.mkdir(mode=0o700)
        config = {'version': 1, 'worker_socket': str(worker / 'w.sock'), 'host_socket': str(host / 'h.sock'),
                  'policy_file': str(host / 'policy.json')}
        yield base, control, worker, host, config


def save(control, config):
    path = control / 'daemon.json'
    path.write_text(json.dumps(config)); path.chmod(0o600)
    return path


def test_absent_and_valid_configuration_without_endpoint_access(resident, monkeypatch):
    _, control, worker, host, config = resident
    assert load_daemon_config(control) is None
    save(control, config)
    original_open, original_stat = os.open, os.stat
    def deny_host_open(path, *args, **kwargs):
        if str(path).startswith(str(host)):
            raise AssertionError('worker attempted to open host-private path')
        return original_open(path, *args, **kwargs)
    def deny_host_stat(path, *args, **kwargs):
        if str(path).startswith(str(host)):
            raise AssertionError('worker attempted to stat host-private path')
        return original_stat(path, *args, **kwargs)
    monkeypatch.setattr(os, 'open', deny_host_open)
    monkeypatch.setattr(os, 'stat', deny_host_stat)
    assert load_daemon_config(control) == config
    assert checked_socket_path(config['worker_socket'], existing=False) == worker / 'w.sock'


@pytest.mark.parametrize('mutator', [
    lambda c: c.update(version=True), lambda c: c.update(extra='x'), lambda c: c.pop('policy_file'),
    lambda c: c.update(worker_socket='relative'), lambda c: c.update(worker_socket='/tmp/../escape'),
    lambda c: c.update(worker_socket='/tmp//' + 'x'), lambda c: c.update(worker_socket='/' + 'a' * 103),
    lambda c: c.update(host_socket=c['worker_socket']),
    lambda c: c.update(host_socket=str(Path(c['worker_socket']).parent / 'other.sock')),
    lambda c: c.update(policy_file=c['worker_socket']),
])
def test_invalid_configuration_fails_closed(resident, mutator):
    _, control, _, _, config = resident
    mutator(config)
    save(control, config)
    with pytest.raises(Fault): load_daemon_config(control)


def test_duplicate_key_and_unsafe_config(resident):
    _, control, _, _, config = resident
    path = save(control, config)
    path.write_text('{"version":1,"version":1}')
    with pytest.raises(Fault): load_daemon_config(control)
    save(control, config).chmod(0o644)
    with pytest.raises(Fault): load_daemon_config(control)
    path.unlink(); path.symlink_to(control / 'missing')
    with pytest.raises(Fault): load_daemon_config(control)
    path.unlink(); os.mkfifo(path, 0o600)
    with pytest.raises(Fault): load_daemon_config(control)


def test_socket_checks_type_owner_mode_and_no_symlinks(resident):
    base, _, worker, _, config = resident
    path = Path(config['worker_socket'])
    assert checked_socket_path(path, existing=False) == path
    with pytest.raises(Fault): checked_socket_path(path, existing=True)
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.bind(str(path)); path.chmod(0o600)
        assert checked_socket_path(path, existing=True) == path
        with pytest.raises(Fault): checked_socket_path(path, existing=False)
        path.chmod(0o666)
        with pytest.raises(Fault): checked_socket_path(path, existing=True)
        path.chmod(0o600)
    finally:
        sock.close(); path.unlink()
    path.write_text('not a socket'); path.chmod(0o600)
    with pytest.raises(Fault): checked_socket_path(path, existing=True)
    path.unlink(); path.symlink_to(base / 'missing')
    with pytest.raises(Fault): checked_socket_path(path, existing=False)
    path.unlink()
    alias = base / 'linked-worker'; alias.symlink_to(worker, target_is_directory=True)
    with pytest.raises(Fault): checked_socket_path(alias / 'w.sock', existing=False)
    worker.chmod(0o755)
    with pytest.raises(Fault): checked_socket_path(path, existing=False)


def test_launchagent_output_safe_and_no_overwrite(resident):
    base, control, _, _, _ = resident
    logs = base / 'logs'; logs.mkdir(mode=0o700)
    output = base / 'agent.plist'
    result = generate_launchagent(control, 'local.gemini-test', sys.executable, output, logs)
    payload = plistlib.loads(output.read_bytes())
    assert payload['ProgramArguments'] == [sys.executable, '-I', '-m', 'gemini_workspace_mcp', '--state-dir', str(control), 'daemon', 'run']
    assert payload['RunAtLoad'] and payload['KeepAlive'] and payload['ThrottleInterval'] == 5 and payload['Umask'] == 0o077
    for path in (output, Path(result['stdout_path']), Path(result['stderr_path'])):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    before = output.read_bytes()
    with pytest.raises(Fault): generate_launchagent(control, 'local.gemini-test', sys.executable, output, logs)
    assert output.read_bytes() == before


def test_launchagent_rolls_back_own_logs_and_rejects_unsafe_paths(resident):
    base, control, _, _, _ = resident
    logs = base / 'logs'; logs.mkdir(mode=0o700)
    output = base / 'agent.plist'; output.write_text('preserve'); output.chmod(0o600)
    with pytest.raises(Fault): generate_launchagent(control, 'local.new', sys.executable, output, logs)
    assert output.read_text() == 'preserve' and list(logs.iterdir()) == []
    output.unlink()
    with pytest.raises(Fault): generate_launchagent(control, '../bad', sys.executable, output, logs)
    logs.chmod(0o755)
    with pytest.raises(Fault): generate_launchagent(control, 'local.new', sys.executable, output, logs)
    assert not output.exists()
