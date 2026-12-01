"""Real SDK clients through CLI proxies; generated state only, no UI or models."""
import asyncio
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .test_persistent import no_secret
from .test_host_stdio import ProtocolFakeNative


FAKE_DAEMON = '''
import gemini_workspace_mcp.resident as resident
from tests.test_host_stdio import ProtocolFakeNative
resident.NativeHelper = lambda policy: ProtocolFakeNative()
from gemini_workspace_mcp.cli import main
main()
'''

class InterruptedSendFake(ProtocolFakeNative):
    async def send(self, prompt_file, receipt_file, *, model):
        await super().send(prompt_file, receipt_file, model=model)
        Path(receipt_file).with_suffix('.sending').write_text('entered')
        await asyncio.Event().wait()


PROXY_WITH_PID = """
import os, sys
from pathlib import Path
record = Path(sys.argv.pop(1))
record.write_text(str(os.getpid()))
record.chmod(0o600)
from gemini_workspace_mcp.cli import main
main()
"""


WORKER_WITHOUT_HOST_ACCESS = '''
import builtins, io, os, sys
from pathlib import Path
private = Path(sys.argv.pop(1))
def guard_path(value):
    if isinstance(value, (str, bytes, os.PathLike)):
        path = Path(os.fsdecode(value)).absolute()
        if path == private or private in path.parents:
            raise PermissionError('host-private access forbidden in worker proxy')
def guarded(original):
    def wrapper(path, *args, **kwargs):
        guard_path(path)
        return original(path, *args, **kwargs)
    return wrapper
builtins.open = guarded(builtins.open)
io.open = guarded(io.open)
os.open = guarded(os.open)
import gemini_workspace_mcp.store as store
import gemini_workspace_mcp.host_policy as policy
def forbidden(*args, **kwargs):
    raise RuntimeError('proxy attempted local backend construction')
store.Store = forbidden
policy.HostPolicy.load = forbidden
from gemini_workspace_mcp.cli import main
main()
'''


class ResidentFixture:
    """A short private pathname avoids macOS's 104-byte AF_UNIX ceiling."""
    def __init__(self, base):
        self.base = base
        self.control = base / 'control'
        self.control.mkdir(mode=0o700)
        self.private = base / 'private'
        self.private.mkdir(mode=0o700)
        worker_run, host_run = base / 'run', self.private / 'run'
        worker_run.mkdir(mode=0o700)
        host_run.mkdir(mode=0o700)
        self.worker_socket, self.host_socket = worker_run / 'w.sock', host_run / 'h.sock'
        self.work = base / 'work'
        self.work.mkdir()
        self.roots = []
        for index in range(2):
            root = self.work / str(index)
            root.mkdir()
            (root / 'input.txt').write_text(f'isolated workspace {index}\n')
            self.roots.append(root)
        binaries = base / 'bin'
        binaries.mkdir(mode=0o700)
        binary = binaries / 'pinned-placeholder'
        shutil.copyfile('/bin/ls', binary)
        binary.chmod(0o700)
        # Ordinary tests never submit. The recovery test explicitly replaces the
        # adapter in its daemon child, so this pinned binary is never executed.
        self.policy = self.private / 'policy.json'
        self.policy.write_text(json.dumps({
            'version': 1, 'allowed_roots': {'generated': {'path': str(self.work), 'mode': 'read_write'}},
            'max_ttl_seconds': 600, 'max_queue': 4, 'requests_per_minute': 60,
            'helper_path': str(binary), 'helper_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
            'helper_timeout_seconds': 2, 'private_dir': str(self.private),
            'origin_host': 'codex', 'model': 'Neon'}))
        self.policy.chmod(0o600)
        self.config = self.control / 'daemon.json'
        self.config.write_text(json.dumps({'version': 1, 'worker_socket': str(self.worker_socket),
                                          'host_socket': str(self.host_socket), 'policy_file': str(self.policy)}))
        self.config.chmod(0o600)
        self.tokens = []
        self.process = None
        self.logs = []
        self.commands = []

    def cli(self, *arguments):
        return ['-m', 'gemini_workspace_mcp', '--state-dir', str(self.control), *arguments]

    def command(self, *arguments):
        return [sys.executable, *self.cli(*arguments)]

    async def run_command(self, *arguments):
        result = await asyncio.to_thread(subprocess.run, self.command(*arguments), input=b'',
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.commands.append(result)
        no_secret(result.stdout, self.tokens)
        no_secret(result.stderr, self.tokens)
        return result

    async def status(self):
        result = await self.run_command('daemon', 'status')
        assert result.returncode == 0
        return json.loads(result.stdout)

    async def start(self, *, fake=False):
        assert self.process is None
        stdout, stderr = tempfile.TemporaryFile(mode='w+b'), tempfile.TemporaryFile(mode='w+b')
        self.logs.extend((stdout, stderr))
        bootstrap = FAKE_DAEMON
        if fake == 'interrupted':
            bootstrap = bootstrap.replace('from tests.test_host_stdio import ProtocolFakeNative',
                                          'from tests.test_resident_integration import InterruptedSendFake as ProtocolFakeNative')
        arguments = (['-c', bootstrap, '--state-dir', str(self.control), 'daemon', 'run']
                     if fake else self.cli('daemon', 'run'))
        self.process = subprocess.Popen([sys.executable, *arguments], stdin=subprocess.DEVNULL,
                                        stdout=stdout, stderr=stderr)
        for _ in range(150):
            if self.process.poll() is not None:
                pytest.fail('Resident daemon exited before creating its endpoints', pytrace=False)
            if self.worker_socket.exists() and self.host_socket.exists():
                state = await self.status()
                if state['status'] == 'ready':
                    assert state['pid'] == self.process.pid
                    assert state['worker_reachable'] and state['host_reachable']
                    assert state['native_helper_accessibility'] == 'not_checked'
                    return state
            await asyncio.sleep(.02)
        pytest.fail('Resident daemon did not become ready within the startup bound', pytrace=False)

    async def stop(self):
        if self.process is None:
            return
        process, self.process = self.process, None
        if process.poll() is None:
            process.terminate()
        try:
            await asyncio.to_thread(process.wait, timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            await asyncio.to_thread(process.wait, timeout=5)
            pytest.fail('Resident daemon did not terminate within five seconds', pytrace=False)

    def create_args(self, index):
        return {'request_key': f'resident-create-{index}', 'contract': 'Read input and create an authorized artifact.',
                'roots': {'work': str(self.roots[index])}, 'mode': 'read_write', 'ttl_seconds': 300,
                'origin_id': f'resident-origin-{index}'}

    def auth(self, task_id):
        record = json.loads((self.private / task_id / 'capability.json').read_text())
        token = record['capability']
        if token not in self.tokens:
            self.tokens.append(token)
        return {'task_id': task_id, 'capability': token}

    @asynccontextmanager
    async def session(self, endpoint, *, deny_host_access=False, pid_file=None):
        arguments = self.cli('serve') if endpoint == 'worker' else self.cli('serve-host', '--policy', str(self.policy))
        if deny_host_access:
            assert endpoint == 'worker'
            arguments = ['-c', WORKER_WITHOUT_HOST_ACCESS, str(self.private), *arguments[2:]]
        if pid_file is not None:
            assert not deny_host_access
            arguments = ['-c', PROXY_WITH_PID, str(pid_file), *arguments[2:]]
        with tempfile.TemporaryFile(mode='w+') as log:
            try:
                async with stdio_client(StdioServerParameters(command=sys.executable, args=arguments), errlog=log) as (reader, writer):
                    async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=10)) as client:
                        initialized = await client.initialize()
                        no_secret(initialized.model_dump_json(), self.tokens)
                        yield client
            finally:
                log.seek(0)
                no_secret(log.read(), self.tokens)

    async def call(self, client, tool, arguments, *, error=False):
        result = await client.call_tool(tool, arguments)
        no_secret(result.model_dump_json(), self.tokens)
        assert result.isError is error
        return result.structuredContent

    def check_logs(self):
        for log in self.logs:
            log.seek(0)
            no_secret(log.read(), self.tokens)
            log.close()
        for result in self.commands:
            no_secret(result.stdout, self.tokens)
            no_secret(result.stderr, self.tokens)


@pytest.fixture
async def resident():
    with tempfile.TemporaryDirectory(prefix='gwr-', dir='/private/tmp') as value:
        harness = ResidentFixture(Path(value))
        try:
            yield harness
        finally:
            await harness.stop()
            harness.check_logs()


async def test_multiple_independent_sdk_sessions_route_requests_and_isolate_tools(resident):
    initial = await resident.start()
    barrier = asyncio.Barrier(2)
    jobs, authorizations = [None, None], [None, None]

    async def lane(index):
        async with resident.session('host') as host, resident.session('worker') as worker:
            host_tools = {tool.name for tool in (await host.list_tools()).tools}
            worker_tools = {tool.name for tool in (await worker.list_tools()).tools}
            assert len(host_tools) == 12 and all(name.startswith('host_task_') for name in host_tools)
            assert len(worker_tools) == 9 and not host_tools & worker_tools
            job = await resident.call(host, 'host_task_create', resident.create_args(index))
            repeated = await resident.call(host, 'host_task_create', resident.create_args(index))
            assert job['task_id'] == repeated['task_id'] and job['state'] == 'queued'
            jobs[index], authorizations[index] = job, resident.auth(job['task_id'])
            await barrier.wait()
            auth, other = authorizations[index], authorizations[1 - index]
            await resident.call(worker, 'task_info', {**auth, 'task_id': other['task_id']}, error=True)
            await resident.call(worker, 'host_task_status', {'task_id': auth['task_id']}, error=True)
            await resident.call(host, 'task_info', auth, error=True)
            # Concurrent clients begin with overlapping JSON-RPC IDs. Different
            # workspace contents and task IDs make response misrouting observable.
            for _ in range(3):
                read, status = await asyncio.gather(
                    resident.call(worker, 'workspace_read', {**auth, 'root': 'work', 'path': 'input.txt'}),
                    resident.call(host, 'host_task_status', {'task_id': auth['task_id']}))
                assert read['content'] == f'isolated workspace {index}\n'
                assert status['task_id'] == auth['task_id'] and status['state'] == 'queued'
            content = f'generated artifact {index}\n'
            written = await resident.call(worker, 'workspace_write', {**auth, 'root': 'work', 'path': 'result.txt',
                                                                    'content': content, 'expected_sha256': None})
            waiting = asyncio.create_task(resident.call(host, 'host_task_wait', {'task_id': auth['task_id'],
                                                                               'timeout_seconds': 2}))
            event = await resident.call(worker, 'task_report', {**auth, 'dedup_key': 'completed-1', 'kind': 'completed',
                                       'observed_at': '2026-12-01T00:00:00Z', 'summary': f'Artifact {index} ready.',
                                       'evidence': ['result.txt', written['sha256']]})
            waited = await waiting
            assert waited['events'][0]['cursor'] == event['cursor']
            assert waited['events'][0]['origin']['id'] == f'resident-origin-{index}'
            verified = await resident.call(host, 'host_task_read', {'task_id': auth['task_id'], 'root': 'work', 'path': 'result.txt'})
            assert verified['content'] == content and verified['sha256'] == written['sha256']
            if index == 0:
                final = await resident.call(host, 'host_task_accept', {'task_id': auth['task_id'], 'cursor': event['cursor'],
                                           'receipt': {'verified_sha256': verified['sha256']}, 'revoke': True})
                assert final['host_received'] and final['revoked']
            else:
                final = await resident.call(host, 'host_task_cancel', {'task_id': auth['task_id']})
                assert final['state'] == 'cancelled' and final['revoked']
            await resident.call(worker, 'task_info', auth, error=True)
            return auth['task_id']

    tasks = await asyncio.gather(lane(0), lane(1))
    assert tasks[0] != tasks[1]
    after = await resident.status()
    assert after['status'] == 'ready' and after['instance_id'] == initial['instance_id']
    assert resident.process.poll() is None
    async with resident.session('host') as reconnected:
        saved = await resident.call(reconnected, 'host_task_result', {'task_id': tasks[0]})
        assert saved['revoked'] and saved['events'][0]['delivery_status'] == 'host_received'


async def test_disconnect_reconnect_does_not_recover_or_resend_running_task(resident):
    pol_data = json.loads(resident.policy.read_text())
    pol_data['max_concurrent_tasks'] = 1
    resident.policy.write_text(json.dumps(pol_data))
    resident.policy.chmod(0o600)
    initial = await resident.start(fake=True)
    async with resident.session('host') as host:
        first = await resident.call(host, 'host_task_create', resident.create_args(0))
        second = await resident.call(host, 'host_task_create', resident.create_args(1))
        task_id = first['task_id']
        resident.auth(task_id)
        started = await resident.call(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'resident-submit'})
        assert started['state'] == 'running' and started['slot_held']
    # Opening fresh host sessions must share the existing controller. A second
    # controller construction would incorrectly set this job recovery_required.
    async with resident.session('host') as host, resident.session('worker') as worker:
        status = await resident.call(host, 'host_task_status', {'task_id': task_id})
        assert status['state'] == 'running' and status['slot_held'] and status['error_code'] is None
        await resident.call(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'resident-submit'})
        await resident.call(host, 'host_task_submit', {'task_id': second['task_id'], 'request_key': 'blocked-submit'}, error=True)
        read = await resident.call(worker, 'workspace_read', {**resident.auth(task_id), 'root': 'work', 'path': 'input.txt'})
        assert read['content'] == 'isolated workspace 0\n'
    assert (resident.private / task_id / 'native-receipt.attempts').read_text() == '1'
    same_process = await resident.status()
    assert same_process['instance_id'] == initial['instance_id'] and same_process['pid'] == initial['pid']
    await resident.stop()
    restarted = await resident.start(fake=True)
    assert restarted['instance_id'] != initial['instance_id']
    async with resident.session('host') as host:
        recovered = await resident.call(host, 'host_task_status', {'task_id': task_id})
        assert recovered['state'] == 'recovery_required' and recovered['slot_held']
        await resident.call(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'resident-submit'})
    assert (resident.private / task_id / 'native-receipt.attempts').read_text() == '1'
    assert resident.process.poll() is None


async def test_second_daemon_is_rejected_without_disturbing_live_endpoints(resident):
    initial = await resident.start()
    identities = [(path.stat().st_dev, path.stat().st_ino) for path in (resident.worker_socket, resident.host_socket)]
    second = await resident.run_command('daemon', 'run')
    assert second.returncode != 0 and second.stdout == b''
    assert json.loads(second.stderr)['error']['code'] == 'host_already_running'
    assert identities == [(path.stat().st_dev, path.stat().st_ino) for path in (resident.worker_socket, resident.host_socket)]
    state = await resident.status()
    assert state['status'] == 'ready' and state['instance_id'] == initial['instance_id']
    async with resident.session('host') as host:
        assert len((await host.list_tools()).tools) == 12


async def test_worker_proxy_never_reads_host_private_or_constructs_local_backend(resident):
    await resident.start()
    async with resident.session('host') as host:
        job = await resident.call(host, 'host_task_create', resident.create_args(0))
    async with resident.session('worker', deny_host_access=True) as worker:
        auth = resident.auth(job['task_id'])
        read = await resident.call(worker, 'workspace_read', {**auth, 'root': 'work', 'path': 'input.txt'})
        assert read['content'] == 'isolated workspace 0\n'
        assert len((await worker.list_tools()).tools) == 9


@pytest.mark.parametrize('endpoint', ['worker', 'host'])
async def test_configured_proxy_fails_closed_when_backend_is_unavailable(resident, endpoint):
    await resident.start()
    await resident.stop()
    arguments = ('serve',) if endpoint == 'worker' else ('serve-host', '--policy', str(resident.policy))
    result = await resident.run_command(*arguments)
    assert result.returncode != 0 and result.stdout == b''
    error = json.loads(result.stderr)
    assert error['ok'] is False and error['error']['code']
    assert resident.process is None
    assert not resident.worker_socket.exists() and not resident.host_socket.exists()


@pytest.mark.parametrize('violation', ['wrong_policy', 'legacy_task'])
async def test_resident_mode_rejects_policy_mismatch_and_legacy_task_entry(resident, violation):
    initial = await resident.start()
    if violation == 'wrong_policy':
        wrong = resident.private / 'different-policy.json'
        shutil.copyfile(resident.policy, wrong)
        wrong.chmod(0o600)
        arguments = ('serve-host', '--policy', str(wrong))
    else:
        arguments = ('serve', '--task-id', 'legacy-task')
    result = await resident.run_command(*arguments)
    assert result.returncode != 0 and result.stdout == b''
    assert json.loads(result.stderr)['ok'] is False
    state = await resident.status()
    assert state['instance_id'] == initial['instance_id'] and state['status'] == 'ready'


async def test_proxy_killed_during_submit_preserves_unknown_attempt_and_other_sessions(resident):
    initial = await resident.start(fake='interrupted')
    pid_file = resident.private / 'interrupted-proxy.pid'
    async with resident.session('worker') as survivor:
        async with resident.session('host', pid_file=pid_file) as host:
            job = await resident.call(host, 'host_task_create', resident.create_args(0))
            task_id = job['task_id']
            auth = resident.auth(task_id)
            sending = resident.private / task_id / 'native-receipt.sending'
            submit = asyncio.create_task(resident.call(host, 'host_task_submit',
                                         {'task_id': task_id, 'request_key': 'interrupted-submit'}))
            for _ in range(100):
                if sending.exists():
                    break
                await asyncio.sleep(.01)
            assert sending.exists(), 'The offline fake never entered its send operation'
            os.kill(int(pid_file.read_text()), signal.SIGTERM)
            with pytest.raises(Exception):
                await asyncio.wait_for(submit, 2)
        # This worker connection predates the killed host connection.
        read = await resident.call(survivor, 'workspace_read', {**auth, 'root': 'work', 'path': 'input.txt'})
        assert read['content'] == 'isolated workspace 0\n'
        async with resident.session('host') as reconnected:
            for _ in range(50):
                state = await resident.call(reconnected, 'host_task_status', {'task_id': task_id})
                if not state['operation_in_progress']:
                    break
                await asyncio.sleep(.01)
            assert state['state'] == 'submission_unknown' and state['slot_held']
            assert state['error_code'] == 'send_cancelled'
            repeated = await resident.call(reconnected, 'host_task_submit',
                                          {'task_id': task_id, 'request_key': 'interrupted-submit'})
            assert repeated['state'] == 'submission_unknown' and repeated['slot_held']
    assert (resident.private / task_id / 'native-receipt.attempts').read_text() == '1'
    status = await resident.status()
    assert status['status'] == 'ready' and status['instance_id'] == initial['instance_id']
