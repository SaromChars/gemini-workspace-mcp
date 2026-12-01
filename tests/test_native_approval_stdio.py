"""Real host/work stdio, with a synthetic native helper and no UI/model execution."""
import json
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .test_host_stdio import setup
from .test_native_approval_control import ApprovalFakeNative, create_rule, install_test_identity
from gemini_workspace_mcp.store import Store
from .test_persistent import no_secret


class ProtocolApprovalFake(ApprovalFakeNative):
    def __init__(self, policy=None):
        path = getattr(policy, 'native_approval_attestation', None)
        identity = None
        if path:
            data = json.loads(Path(path).read_text())
            identity = {'data': data, 'path': Path(path),
                        'sha256': policy.native_approval_attestation_sha256, 'canonical_tool': data['canonical_tool']}
        super().__init__(identity)
        self.cards = [{'path': 'result.json', 'content': '{"sum":17}\n'},
                      {'path': 'proof.json', 'content': '{"sum":17,"verified":true}\n'}]
        self.consume_on_approve = True

    async def inspect_approval(self, receipt_file, prompt_file, output_file, *, model):
        result = await super().inspect_approval(receipt_file, prompt_file, output_file, model=model)
        Path(receipt_file).with_suffix('.inspections').write_text(str(self.inspect_calls))
        return result

    async def approve(self, receipt_file, prompt_file, approval_file, *, model):
        result = await super().approve(receipt_file, prompt_file, approval_file, model=model)
        Path(receipt_file).with_suffix('.approvals').write_text(json.dumps({
            'attempts': self.approve_calls, 'pressed': self.pressed, 'authorization_path': str(approval_file)}))
        return result


@asynccontextmanager
async def session(arguments, tokens):
    with tempfile.TemporaryFile(mode='w+') as log:
        try:
            async with stdio_client(StdioServerParameters(command=sys.executable, args=arguments), errlog=log) as (reader, writer):
                async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=10)) as client:
                    await client.initialize()
                    yield client
        finally:
            log.seek(0)
            no_secret(log.read(), tokens)


async def checked(client, name, arguments, tokens, *, error=False):
    response = await client.call_tool(name, arguments)
    no_secret(response.model_dump_json(), tokens)
    assert response.isError is error
    return response.structuredContent


HOST_SCRIPT = '''
import sys
from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.host_policy import HostPolicy
from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.host_server import create_host_server, exclusive_host
from tests.test_native_approval_stdio import ProtocolApprovalFake
store=Store(sys.argv[1])
with exclusive_host(store):
    policy=HostPolicy.load(sys.argv[2],store)
    create_host_server(HostController(store,policy,ProtocolApprovalFake(policy))).run(transport='stdio')
'''


async def test_real_sdk_two_approval_cards_work_reports_host_verification_and_revoke(tmp_path):
    private, roots, policy_file = setup(tmp_path)
    identity = install_test_identity(Store(tmp_path / 'control'), private)
    policy = json.loads(policy_file.read_text())
    policy['allow_native_write_approval'] = True
    policy['native_server_name'] = 'gemini-workspace'
    policy['native_approval_attestation'] = str(identity['path'])
    policy['native_approval_attestation_sha256'] = identity['sha256']
    policy_file.write_text(json.dumps(policy))
    policy_file.chmod(0o600)
    control = tmp_path / 'control'
    host_arguments = ['-c', HOST_SCRIPT, str(control), str(policy_file)]
    worker_arguments = ['-m', 'gemini_workspace_mcp', '--state-dir', str(control), 'serve']
    tokens = []
    async with session(host_arguments, tokens) as host, session(worker_arguments, tokens) as worker:
        host_tools = {tool.name: tool for tool in (await host.list_tools()).tools}
        worker_names = {tool.name for tool in (await worker.list_tools()).tools}
        assert 'host_task_advance' in host_tools and 'host_task_advance' not in worker_names
        assert identity['canonical_tool'] in worker_names and 'workspace_write' in worker_names
        assert len(worker_names) == 10
        annotations = host_tools['host_task_advance'].annotations
        assert annotations.readOnlyHint is False and annotations.destructiveHint is True
        assert annotations.idempotentHint is False and annotations.openWorldHint is True
        assert 'native_write_rules' in host_tools['host_task_create'].inputSchema['properties']
        job = await checked(host, 'host_task_create', {
            'request_key': 'approval-create', 'contract': 'Create result.json and proof.json, read back, then report.',
            'roots': {'work': str(roots[0])}, 'mode': 'read_write', 'ttl_seconds': 300,
            'origin_id': 'sdk-approval-origin', 'native_write_rules': [create_rule(), create_rule('proof.json')]}, tokens)
        task_id = job['task_id']
        assert job['auto_write_tool'] == identity['canonical_tool']
        tokens.append(json.loads((private / task_id / 'capability.json').read_text())['capability'])
        no_secret(job, tokens)
        auth = {'task_id': task_id, 'capability': tokens[0]}
        await checked(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'approval-submit'}, tokens)
        waited = await checked(host, 'host_task_wait', {'task_id': task_id, 'timeout_seconds': 0.01}, tokens)
        assert waited['timed_out']
        marker = private / task_id / 'native-receipt.approvals'
        assert not marker.exists()
        artifacts = [('result.json', '{"sum":17}\n'), ('proof.json', '{"sum":17,"verified":true}\n')]
        hashes = []
        for index, (path, content) in enumerate(artifacts, 1):
            advanced = await checked(host, 'host_task_advance', {'task_id': task_id, 'timeout_seconds': 0.1}, tokens)
            approval = advanced['native_approval']
            assert approval['status'] == 'approved' and approval['attempt_count'] == index
            assert set(approval) == {'status', 'reason', 'attempt_count'}
            pressed = json.loads(marker.read_text())
            assert pressed['attempts'] == pressed['pressed'] == index
            assert not Path(pressed['authorization_path']).exists()
            assert not (roots[0] / path).exists(), 'Approval must not substitute for the worker write'
            written = await checked(worker, identity['canonical_tool'], {**auth, 'root': 'work', 'path': path, 'content': content}, tokens)
            actual = await checked(worker, 'workspace_read', {**auth, 'root': 'work', 'path': path}, tokens)
            assert actual['content'] == content and actual['sha256'] == written['sha256']
            hashes.append(written['sha256'])
        event = await checked(worker, 'task_report', {**auth, 'dedup_key': 'completed-1', 'kind': 'completed',
                              'observed_at': '2026-12-01T00:00:00Z', 'summary': 'Both generated artifacts verified.',
                              'evidence': ['result.json', hashes[0], 'proof.json', hashes[1]]}, tokens)
        received = await checked(host, 'host_task_result', {'task_id': task_id}, tokens)
        assert received['events'][0]['cursor'] == event['cursor']
        for (path, content), checksum in zip(artifacts, hashes):
            verified = await checked(host, 'host_task_read', {'task_id': task_id, 'root': 'work', 'path': path}, tokens)
            assert verified['content'] == content and verified['sha256'] == checksum
        stopped = await checked(host, 'host_task_reconcile', {'task_id': task_id}, tokens)
        assert stopped['state'] == 'stopped' and not stopped['slot_held']
        accepted = await checked(host, 'host_task_accept', {'task_id': task_id, 'cursor': event['cursor'],
                                 'receipt': {'verified': True, 'artifact_sha256': hashes}, 'revoke': True}, tokens)
        assert accepted['host_received'] and accepted['revoked']
        await checked(worker, 'task_info', auth, tokens, error=True)
        assert json.loads(marker.read_text())['pressed'] == 2
        assert (private / task_id / 'native-receipt.attempts').read_text() == '1'
    async with session(host_arguments, tokens) as restarted:
        saved = await checked(restarted, 'host_task_result', {'task_id': task_id}, tokens)
        assert saved['revoked'] and saved['events'][0]['delivery_status'] == 'host_received'
        assert saved['native_approval']['attempt_count'] == 2
        assert json.loads(marker.read_text())['pressed'] == 2


async def test_real_host_policy_default_denies_native_rules_and_advance_is_disabled(tmp_path):
    private, roots, policy_file = setup(tmp_path)
    control = tmp_path / 'control'
    tokens = []
    async with session(['-c', HOST_SCRIPT, str(control), str(policy_file)], tokens) as host:
        parameters = {'request_key': 'default-policy', 'contract': 'Read only generated material.',
                      'roots': {'work': str(roots[0])}, 'mode': 'read_write', 'ttl_seconds': 300, 'origin_id': 'origin'}
        await checked(host, 'host_task_create', {**parameters, 'native_write_rules': [create_rule()]}, tokens, error=True)
        job = await checked(host, 'host_task_create', parameters, tokens)
        task_id = job['task_id']
        tokens.append(json.loads((private / task_id / 'capability.json').read_text())['capability'])
        await checked(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'submit-default'}, tokens)
        advanced = await checked(host, 'host_task_advance', {'task_id': task_id, 'timeout_seconds': 0.01}, tokens)
        assert advanced['native_approval']['status'] == 'disabled'
        assert advanced['native_approval']['attempt_count'] == 0
        assert not (private / task_id / 'native-receipt.inspections').exists()


async def test_real_sdk_rule_schema_requires_explicit_nullable_digest_and_exact_fields(tmp_path):
    private, roots, policy_file = setup(tmp_path)
    identity = install_test_identity(Store(tmp_path / 'control'), private)
    policy = json.loads(policy_file.read_text())
    policy['allow_native_write_approval'] = True
    policy['native_server_name'] = 'gemini-workspace'
    policy['native_approval_attestation'] = str(identity['path'])
    policy['native_approval_attestation_sha256'] = identity['sha256']
    policy_file.write_text(json.dumps(policy))
    policy_file.chmod(0o600)
    tokens = []
    async with session(['-c', HOST_SCRIPT, str(tmp_path / 'control'), str(policy_file)], tokens) as host:
        parameters = {'contract': 'Create explicitly authorized result.', 'roots': {'work': str(roots[0])},
                      'mode': 'read_write', 'ttl_seconds': 300, 'origin_id': 'schema-origin'}
        invalid_rules = [
            [{'root': 'work', 'path': 'result.json', 'operation': 'create'}],
            [{**create_rule(), 'unknown': True}],
            [{**create_rule(), 'operation': 'delete'}],
            [create_rule(), create_rule()],
            [{**create_rule(), 'root': 'outside'}],
            [{**create_rule(), 'operation': 'update', 'expected_sha256': 'A' * 64}],
            [create_rule(f'result-{index}.json') for index in range(17)],
            None,
        ]
        for index, rules in enumerate(invalid_rules):
            await checked(host, 'host_task_create', {**parameters, 'request_key': f'invalid-{index}',
                                                   'native_write_rules': rules}, tokens, error=True)
        assert not any(item.is_dir() for item in private.iterdir())
        valid = await checked(host, 'host_task_create', {**parameters, 'request_key': 'valid-explicit-null',
                                                       'native_write_rules': [create_rule()]}, tokens)
        assert valid['state'] == 'queued' and valid['native_approval']['attempt_count'] == 0
