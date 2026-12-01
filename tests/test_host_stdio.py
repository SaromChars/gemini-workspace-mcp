"""Real host/work MCP protocol integration; native UI is an explicit fake adapter."""
import hashlib
import json
import shutil
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .test_persistent import no_secret


class ProtocolFakeNative:
    """Synthetic execution evidence only: does not start Gemini or a model."""
    def _id(self, receipt):
        return Path(receipt).parent.name

    async def prepare(self, prompt_file, receipt_file):
        Path(receipt_file).write_text(json.dumps({'receipt_id': self._id(receipt_file)}))
        return {'preparation_verified': True, 'submitted': False, 'receipt_id': self._id(receipt_file)}

    async def send(self, prompt_file, receipt_file):
        marker = Path(receipt_file).with_suffix('.attempts')
        count = int(marker.read_text()) if marker.exists() else 0
        marker.write_text(str(count + 1))
        return {'submitted': True, 'running_verified': True, 'receipt_id': self._id(receipt_file)}

    async def status(self, receipt_file, prompt_file=None):
        return {'submitted': True, 'stop_verified': True, 'receipt_id': self._id(receipt_file)}

    async def stop(self, receipt_file):
        return {'submitted': True, 'stop_verified': True, 'receipt_id': self._id(receipt_file)}


@asynccontextmanager
async def session(command, args):
    with tempfile.TemporaryFile(mode='w+') as log:
        async with stdio_client(StdioServerParameters(command=command, args=args), errlog=log) as (reader, writer):
            async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=15)) as client:
                await client.initialize()
                yield client


def setup(tmp_path):
    private = tmp_path / 'host-private'
    private.mkdir(mode=0o700)
    work = tmp_path / 'workspaces'
    work.mkdir()
    roots = [work / name for name in ('one', 'two')]
    for index, root in enumerate(roots):
        root.mkdir()
        (root / 'input.json').write_text(json.dumps({'values': [index + 1, 7, 9]}))
    binaries = tmp_path / 'binaries'
    binaries.mkdir()
    binary = binaries / 'pinned-native-placeholder'
    # Only policy verification reads this binary; ProtocolFakeNative performs no exec.
    shutil.copy2(Path(sys.executable).resolve(), binary)
    policy = private / 'policy.json'
    policy.write_text(json.dumps({
        'version': 1, 'allowed_roots': {'generated': {'path': str(work), 'mode': 'read_write'}},
        'max_ttl_seconds': 600, 'max_queue': 4, 'requests_per_minute': 30,
        'helper_path': str(binary), 'helper_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'helper_timeout_seconds': 5, 'private_dir': str(private), 'origin_host': 'codex', 'model': 'Neon',
        'max_concurrent_tasks': 1}))
    policy.chmod(0o600)
    return private, roots, policy


async def call(client, name, args, *, error=False):
    result = await client.call_tool(name, args)
    assert result.isError is error
    return result.structuredContent


async def test_host_protocol_create_submit_verify_accept_and_reuse(tmp_path):
    private, roots, policy = setup(tmp_path)
    control = tmp_path / 'control'
    script = '''
import sys
from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.host_policy import HostPolicy
from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.host_server import create_host_server, exclusive_host
from tests.test_host_stdio import ProtocolFakeNative
store=Store(sys.argv[1])
with exclusive_host(store):
    policy=HostPolicy.load(sys.argv[2],store)
    create_host_server(HostController(store,policy,ProtocolFakeNative())).run(transport='stdio')
'''
    host_args = ['-c', script, str(control), str(policy)]
    work_args = ['-m', 'gemini_workspace_mcp', '--state-dir', str(control), 'serve']
    tokens = []
    async with session(sys.executable, host_args) as host, session(sys.executable, work_args) as worker:
        host_names = {tool.name for tool in (await host.list_tools()).tools}
        work_names = {tool.name for tool in (await worker.list_tools()).tools}
        assert len(host_names) == 12 and all(name.startswith('host_task_') for name in host_names)
        assert len(work_names) == 9 and not (host_names & work_names)
        jobs = []
        for index, root in enumerate(roots):
            args = {'request_key': f'create-{index}', 'contract': 'Read input.json and create result.json with its sum.',
                    'roots': {'work': str(root)}, 'mode': 'read_write', 'ttl_seconds': 300, 'origin_id': 'host-origin'}
            job = await call(host, 'host_task_create', args)
            repeated = await call(host, 'host_task_create', args)
            assert job['task_id'] == repeated['task_id'] and job['state'] == 'queued'
            credential = json.loads((private / job['task_id'] / 'capability.json').read_text())
            tokens.append(credential['capability'])
            no_secret([job, repeated], tokens)
            jobs.append(job)
        first = jobs[0]['task_id']
        started = await call(host, 'host_task_submit', {'task_id': first, 'request_key': 'send-one'})
        assert started['state'] == 'running' and started['slot_held']
        await call(host, 'host_task_submit', {'task_id': first, 'request_key': 'send-one'})
        assert (private / first / 'native-receipt.attempts').read_text() == '1'
        await call(host, 'host_task_submit', {'task_id': jobs[1]['task_id'], 'request_key': 'send-two'}, error=True)
        auth = {'task_id': first, 'capability': tokens[0]}
        read = await call(worker, 'workspace_read', {**auth, 'root': 'work', 'path': 'input.json'})
        artifact = json.dumps({'sum': sum(json.loads(read['content'])['values'])}) + '\n'
        written = await call(worker, 'workspace_write', {**auth, 'root': 'work', 'path': 'result.json', 'content': artifact})
        event = await call(worker, 'task_report', {**auth, 'dedup_key': 'completed-1', 'kind': 'completed',
                           'observed_at': '2026-12-01T00:00:00Z', 'summary': 'Result artifact created.',
                           'evidence': ['result.json', written['sha256']]})
        received = await call(host, 'host_task_result', {'task_id': first})
        assert received['events'][0]['origin'] == {'host': 'codex', 'id': 'host-origin'}
        verified = await call(host, 'host_task_read', {'task_id': first, 'root': 'work', 'path': 'result.json'})
        assert verified['content'] == artifact and verified['sha256'] == written['sha256']
        stopped = await call(host, 'host_task_reconcile', {'task_id': first})
        assert stopped['state'] == 'stopped' and not stopped['slot_held']
        accepted = await call(host, 'host_task_accept', {'task_id': first, 'cursor': event['cursor'],
                              'receipt': {'verified': True, 'sha256': verified['sha256']}, 'revoke': True})
        assert accepted['host_received'] and accepted['revoked']
        await call(host, 'host_task_read', {'task_id': first, 'root': 'work', 'path': 'result.json'}, error=True)
        await call(worker, 'workspace_read', {**auth, 'root': 'work', 'path': 'input.json'}, error=True)
        second = jobs[1]['task_id']
        started_two = await call(host, 'host_task_submit', {'task_id': second, 'request_key': 'send-two'})
        assert started_two['state'] == 'running'
        second_read = await call(worker, 'workspace_read', {'task_id': second, 'capability': tokens[1],
                                 'root': 'work', 'path': 'input.json'})
        assert json.loads(second_read['content'])['values'][0] == 2
        await call(worker, 'task_info', {'task_id': second, 'capability': tokens[0]}, error=True)
        cancelled = await call(host, 'host_task_cancel', {'task_id': second})
        assert cancelled['revoked'] and not cancelled['slot_held']
        no_secret([started, received, verified, stopped, accepted, started_two, cancelled], tokens)
    async with session(sys.executable, host_args) as restarted:
        saved = await call(restarted, 'host_task_result', {'task_id': first})
        assert saved['revoked'] and saved['events'][0]['delivery_status'] == 'host_received'
        no_secret(saved, tokens)
