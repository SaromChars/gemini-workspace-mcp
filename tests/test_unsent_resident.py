"""Unsent recovery through real resident MCP clients, with a strictly offline helper."""
import asyncio
import hashlib
import json
import tempfile
from pathlib import Path

import pytest

from gemini_workspace_mcp.store import Store
from . import test_resident_integration as integration
from .test_host_stdio import ProtocolFakeNative


class ResidentUnsentFake(ProtocolFakeNative):
    def __init__(self, policy):
        self.private = Path(policy.private_dir)

    def behavior(self):
        path = self.private / 'test-behavior.json'
        return json.loads(path.read_text()) if path.exists() else {}

    async def prepare(self, prompt_file, receipt_file, *, model):
        if self.behavior().get('prepare') == 'running':
            return {**await super().prepare(prompt_file, receipt_file, model=model), 'native_phase': 'prepared'}
        return {'preparation_verified': False, 'submitted': False, 'preparation_no_effect': False,
                'native_phase': 'prepare', 'ui_mutation_possible': True, 'unsent_verified': True,
                'send_attempted': False, 'error_code': 'draft_identity_unknown'}

    async def inspect_unsent(self, prompt_file, task_id):
        marker = self.private / 'inspection-count'
        marker.write_text(str(int(marker.read_text()) + 1 if marker.exists() else 1))
        (self.private / 'inspection-entered').write_text(task_id)
        if self.behavior().get('gate'):
            while not (self.private / 'inspection-release').exists():
                await asyncio.sleep(.01)
        prompt = Path(prompt_file).read_bytes()
        return {'state': 'unsent_context_empty', 'unsent_context_verified': True, 'unsent_draft_present': False,
                'cleanup_verified': True, 'task_id': task_id, 'prompt_length': len(prompt),
                'running': False, 'pid': 123, 'version': '1.150.3.1601',
                'observation_basis': 'fresh_task_no_chips_two_snapshots',
                'prompt_sha256': hashlib.sha256(prompt).hexdigest()}

    async def status(self, receipt_file, prompt_file=None, *, model):
        return {'stop_verified': False, 'receipt_id': self._id(receipt_file), 'error_code': 'receipt_unavailable'}

    async def stop(self, receipt_file, *, model):
        return {'stop_verified': False, 'receipt_id': self._id(receipt_file), 'error_code': 'stop_unverified'}


BOOTSTRAP = '''
import gemini_workspace_mcp.resident as resident
from tests.test_unsent_resident import ResidentUnsentFake
resident.NativeHelper = ResidentUnsentFake
from gemini_workspace_mcp.cli import main
main()
'''


@pytest.fixture
async def resident(monkeypatch):
    monkeypatch.setattr(integration, 'FAKE_DAEMON', BOOTSTRAP)
    with tempfile.TemporaryDirectory(prefix='gwu-', dir='/private/tmp') as value:
        harness = integration.ResidentFixture(Path(value))
        policy = json.loads(harness.policy.read_text())
        policy['helper_timeout_seconds'] = 5
        harness.policy.write_text(json.dumps(policy))
        try:
            yield harness
        finally:
            await harness.stop()
            harness.check_logs()


def probes(resident):
    path = resident.private / 'inspection-count'
    return int(path.read_text()) if path.exists() else 0


def downgrade_generated_database(resident):
    with Store(resident.control).connect() as db:
        columns = {row[1] for row in db.execute('PRAGMA table_info(host_jobs)')}
        for name in ('first_failure_code', 'first_failure_phase', 'native_phase', 'send_admitted',
                     'prepare_evidence', 'recovery_basis'):
            if name in columns:
                db.execute(f'ALTER TABLE host_jobs DROP COLUMN {name}')


async def test_two_host_sessions_share_one_unsent_probe_and_revoke_without_resend(resident):
    initial = await resident.start(fake=True)
    (resident.private / 'test-behavior.json').write_text(json.dumps({'gate': True}))
    async with resident.session('host') as first, resident.session('host') as second, resident.session('worker') as worker:
        tools = {tool.name for tool in (await first.list_tools()).tools}
        assert len(tools) == 12 and 'host_task_reconcile' in tools
        assert not any('unsent' in name for name in tools)
        created = await resident.call(first, 'host_task_create', resident.create_args(0))
        task_id = created['task_id']
        auth = resident.auth(task_id)
        started = await resident.call(first, 'host_task_submit', {'task_id': task_id, 'request_key': 'unsent-submit'})
        assert started['state'] == 'recovery_required' and started['send_admitted'] is False
        assert started['first_failure_code'] == 'draft_identity_unknown'
        pending = asyncio.create_task(resident.call(first, 'host_task_reconcile', {'task_id': task_id}))
        try:
            for _ in range(100):
                if (resident.private / 'inspection-entered').exists():
                    break
                await asyncio.sleep(.01)
            assert probes(resident) == 1
            duplicate = await resident.call(second, 'host_task_reconcile', {'task_id': task_id})
            assert duplicate['slot_held'] and duplicate['operation_in_progress']
            cancelled = await resident.call(second, 'host_task_cancel', {'task_id': task_id})
            assert cancelled['revoked'] and cancelled['slot_held']
            await resident.call(worker, 'task_info', auth, error=True)
            (resident.private / 'inspection-release').write_text('release generated gate')
            recovered = await pending
            assert recovered['state'] == 'cancelled' and recovered['revoked'] and not recovered['slot_held']
            assert recovered['first_failure_code'] == started['first_failure_code'] and recovered['recovery_basis']
            repeated = await resident.call(second, 'host_task_reconcile', {'task_id': task_id})
            assert repeated['state'] == 'cancelled' and probes(resident) == 1
            await resident.call(second, 'host_task_submit', {'task_id': task_id, 'request_key': 'unsent-submit'})
            assert not (resident.private / task_id / 'native-receipt.attempts').exists()
            await resident.call(worker, 'task_info', auth, error=True)
        finally:
            if not pending.done():
                pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
    status = await resident.status()
    assert status['instance_id'] == initial['instance_id'] and status['status'] == 'ready'


async def test_legacy_revoked_unsent_snapshot_recovers_only_after_restart_and_bound_inspection(resident):
    await resident.start(fake=True)
    async with resident.session('host') as host:
        job = await resident.call(host, 'host_task_create', resident.create_args(0))
        task_id = job['task_id']
        auth = resident.auth(task_id)
        submitted = await resident.call(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'legacy-submit'})
        assert submitted['slot_held'] and submitted['receipt_id'] is None
    await resident.stop()
    Store(resident.control).revoke(task_id)
    downgrade_generated_database(resident)
    await resident.start(fake=True)
    async with resident.session('host') as host, resident.session('worker') as worker:
        restored = await resident.call(host, 'host_task_status', {'task_id': task_id})
        assert restored['send_admitted'] is None and restored['slot_held'] and restored['revoked']
        assert probes(resident) == 0
        await resident.call(worker, 'task_info', auth, error=True)
        recovered = await resident.call(host, 'host_task_reconcile', {'task_id': task_id})
        assert recovered['state'] == 'cancelled' and recovered['revoked'] and not recovered['slot_held']
        assert recovered['recovery_basis'] and probes(resident) == 1
        await resident.call(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'legacy-submit'})
        assert not (resident.private / task_id / 'native-receipt.attempts').exists()
    await resident.stop()
    await resident.start(fake=True)
    async with resident.session('host') as host:
        saved = await resident.call(host, 'host_task_result', {'task_id': task_id})
        assert saved['state'] == 'cancelled' and not saved['slot_held'] and saved['revoked']
        assert probes(resident) == 1


async def test_sent_task_with_missing_receipt_never_uses_unsent_probe_after_restart(resident):
    (resident.private / 'test-behavior.json').write_text(json.dumps({'prepare': 'running'}))
    await resident.start(fake=True)
    async with resident.session('host') as host:
        job = await resident.call(host, 'host_task_create', resident.create_args(0))
        task_id = job['task_id']
        resident.auth(task_id)
        running = await resident.call(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'sent-submit'})
        assert running['send_admitted'] is True and running['state'] == 'running' and running['receipt_id']
    (resident.private / task_id / 'native-receipt.json').unlink()
    await resident.stop()
    await resident.start(fake=True)
    async with resident.session('host') as host:
        state = await resident.call(host, 'host_task_reconcile', {'task_id': task_id})
        assert state['slot_held'] and state['send_admitted'] is True and state['state'] == 'recovery_required'
        assert probes(resident) == 0
        await resident.call(host, 'host_task_submit', {'task_id': task_id, 'request_key': 'sent-submit'})
        assert (resident.private / task_id / 'native-receipt.attempts').read_text() == '1'
