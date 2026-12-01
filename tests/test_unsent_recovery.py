"""Evidence-based unsent recovery against generated databases and offline helpers."""
import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store
from .test_host_control import FakeHelper, FakePolicy
from .test_persistent import no_secret


class UnsentHelper(FakeHelper):
    def __init__(self):
        super().__init__()
        self.prepare_result = {'preparation_verified': False, 'submitted': False,
                               'preparation_no_effect': False, 'native_phase': 'prepare',
                               'ui_mutation_possible': True, 'unsent_verified': True, 'send_attempted': False,
                               'error_code': 'draft_identity_unknown'}
        self.unsent_changes = {}
        self.unsent_gate = None
        self.unsent_entered = asyncio.Event()

    async def inspect_unsent(self, prompt_file, task_id):
        self.calls.append(('inspect_unsent', prompt_file))
        self.unsent_entered.set()
        if self.unsent_gate is not None:
            await self.unsent_gate.wait()
        if isinstance(self.unsent_changes, Exception):
            raise self.unsent_changes
        prompt = Path(prompt_file).read_bytes()
        return {'state': 'unsent_context_empty', 'unsent_context_verified': True, 'unsent_draft_present': False,
                'cleanup_verified': True, 'task_id': task_id, 'prompt_length': len(prompt),
                'running': False, 'pid': 123, 'version': '1.150.3.1601',
                'observation_basis': 'fresh_task_no_chips_two_snapshots',
                'prompt_sha256': hashlib.sha256(prompt).hexdigest(),
                **self.unsent_changes}


class Harness:
    def __init__(self, base):
        self.store = Store(base / 'control')
        self.policy = FakePolicy(base)
        self.helper = UnsentHelper()
        self.controller = HostController(self.store, self.policy, self.helper)
        self.tokens = []
        self.pending = []

    def spawn(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.pending.append(task)
        return task

    def create(self, key='create-1'):
        job = self.controller.create(key, 'Read generated material and report.', {'work': str(self.policy.root)},
                                     'read_write', 300, 'unsent-origin')
        credential = json.loads((self.policy.private_dir / job['task_id'] / 'capability.json').read_text())
        self.tokens.append(credential['capability'])
        return job['task_id']

    async def failed_prepare(self):
        task_id = self.create()
        state = await self.controller.submit(task_id, 'submit-1')
        assert state['state'] == 'recovery_required' and state['slot_held']
        assert state['send_admitted'] is False
        return task_id, self.public(state)

    def public(self, state):
        no_secret(state, self.tokens)
        assert 'content' not in (state.get('prepare_evidence') or {})
        assert 'detail' not in (state.get('prepare_evidence') or {})
        return state

    def restore(self):
        self.controller = HostController(Store(self.store.directory), self.policy, self.helper)

    def calls(self, method):
        return sum(item[0] == method for item in self.helper.calls)

    def make_legacy_snapshot(self, task_id, *, state='recovery_required'):
        # Only this generated database is downgraded. Dropping the new columns
        # exercises the actual 0.4 -> 0.4.1 migration rather than setting NULL in
        # an already-migrated table and accidentally bypassing migration logic.
        with self.store.connect() as db:
            db.execute('UPDATE host_jobs SET state=?,receipt_id=NULL,conversation_id=NULL,owner=NULL,operation=NULL WHERE task_id=?',
                       (state, task_id))
            columns = {row[1] for row in db.execute('PRAGMA table_info(host_jobs)')}
            for name in ('first_failure_code', 'first_failure_phase', 'native_phase', 'send_admitted',
                         'prepare_evidence', 'recovery_basis'):
                if name in columns:
                    db.execute(f'ALTER TABLE host_jobs DROP COLUMN {name}')
        self.restore()
        assert self.controller.status(task_id)['send_admitted'] is None


@pytest.fixture
async def harness(tmp_path):
    value = Harness(tmp_path)
    try:
        yield value
    finally:
        for task in value.pending:
            if not task.done():
                task.cancel()
        await asyncio.gather(*value.pending, return_exceptions=True)


@pytest.mark.parametrize('phase,code', [('prepare_preflight', 'helper_integrity_failed'), ('prepare_new', 'accessibility_permission_required')])
async def test_verified_prepare_no_effect_releases_only_its_slot_without_ui_cleanup(harness, phase, code):
    task_id = harness.create()
    harness.helper.prepare_result = {'preparation_verified': False, 'submitted': False, 'native_phase': phase,
                                     'preparation_no_effect': True, 'ui_mutation_possible': False,
                                     'unsent_verified': True, 'send_attempted': False,
                                     'state': 'blocked', 'error_code': code}
    unrelated = harness.policy.private_dir / 'unrelated-draft.txt'
    unrelated.write_text('An unrelated user draft must remain unchanged.')
    result = harness.public(await harness.controller.submit(task_id, 'submit-1'))
    assert result['state'] == 'failed' and result['revoked']
    assert not result['slot_held'] and not result['cleanup_pending']
    assert result['send_admitted'] is False
    assert (result['first_failure_code'], result['first_failure_phase']) == (code, phase)
    assert [item[0] for item in harness.helper.calls] == ['prepare']
    assert unrelated.read_text() == 'An unrelated user draft must remain unchanged.'
    repeated = await harness.controller.submit(task_id, 'submit-1')
    assert repeated['state'] == 'failed' and harness.calls('prepare') == 1


async def test_new_success_then_prepare_failure_preserves_slot_and_original_failure(harness):
    task_id, result = await harness.failed_prepare()
    assert result['cleanup_pending'] and not result['revoked']
    assert result['first_failure_code'] == 'draft_identity_unknown'
    assert result['first_failure_phase'] == 'prepare'
    assert harness.calls('send') == 0
    harness.helper.unsent_changes = {'unsent_draft_present': True, 'cleanup_verified': False}
    inspected = harness.public(await harness.controller.reconcile(task_id))
    assert inspected['slot_held'] and inspected['state'] == 'recovery_required'
    assert inspected['first_failure_code'] == 'draft_identity_unknown'
    assert harness.calls('inspect_unsent') == 1 and harness.calls('status') == 0


@pytest.mark.parametrize('interruption', ['timeout', 'cancel'])
async def test_prepare_timeout_or_cancellation_without_typed_proof_stays_held(harness, interruption):
    task_id = harness.create()
    harness.helper.prepare_gate = asyncio.Event()
    if interruption == 'timeout':
        harness.policy.helper_timeout_seconds = .02
        state = await harness.controller.submit(task_id, 'submit-1')
    else:
        pending = harness.spawn(harness.controller.submit(task_id, 'submit-1'))
        for _ in range(50):
            if harness.calls('prepare'):
                break
            await asyncio.sleep(.005)
        assert harness.calls('prepare') == 1
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        state = harness.controller.status(task_id)
    assert state['state'] == 'recovery_required' and state['slot_held'] and state['cleanup_pending']
    assert state['send_admitted'] is False and state['first_failure_code']
    assert harness.calls('send') == harness.calls('inspect_unsent') == 0


@pytest.mark.parametrize('changes', [
    {'task_id': 'wrong-task'}, {'prompt_sha256': '0' * 64}, {'unsent_context_verified': False},
    {'unsent_context_verified': 1}, {'unsent_draft_present': True}, {'unsent_draft_present': None},
    {'cleanup_verified': False}, {'cleanup_verified': 1}, {'running': True}, {'pid': True},
    {'prompt_length': -1}, {'observation_basis': 'unrelated_view'}, {'version': 'unknown'},
    RuntimeError('synthetic inspection error'),
])
async def test_unbound_or_incomplete_unsent_evidence_never_releases_slot(harness, changes):
    task_id, original = await harness.failed_prepare()
    harness.helper.unsent_changes = changes
    result = harness.public(await harness.controller.reconcile(task_id))
    assert result['slot_held'] and result['state'] == 'recovery_required'
    assert not result['revoked']
    assert result['first_failure_code'] == original['first_failure_code']
    assert result['first_failure_phase'] == original['first_failure_phase']
    assert harness.calls('send') == 0


@pytest.mark.parametrize('withdrawal', ['none', 'revoke', 'cancel'])
async def test_exact_empty_context_recovers_without_send_and_never_regrants(harness, withdrawal):
    task_id, original = await harness.failed_prepare()
    if withdrawal == 'revoke':
        harness.store.revoke(task_id)
    elif withdrawal == 'cancel':
        harness.helper.unsent_changes = {'unsent_context_verified': False}
        pending = await harness.controller.cancel(task_id)
        assert pending['revoked'] and pending['slot_held']
        harness.helper.unsent_changes = {}
    state = harness.public(await harness.controller.reconcile(task_id))
    assert state['state'] == ('failed' if withdrawal == 'none' else 'cancelled')
    assert state['revoked'] and not state['slot_held'] and not state['cleanup_pending']
    assert state['recovery_basis']
    assert (state['first_failure_code'], state['first_failure_phase']) == (original['first_failure_code'], original['first_failure_phase'])
    count = harness.calls('inspect_unsent')
    assert (await harness.controller.reconcile(task_id))['state'] == state['state']
    assert (await harness.controller.submit(task_id, 'submit-1'))['state'] == state['state']
    assert harness.calls('inspect_unsent') == count and harness.calls('send') == 0
    with pytest.raises(Fault):
        harness.store.task(task_id)


async def test_external_revocation_alone_is_not_unsent_cleanup_evidence(harness):
    task_id, _ = await harness.failed_prepare()
    harness.store.revoke(task_id)
    harness.helper.unsent_changes = {'unsent_context_verified': False, 'error_code': 'context_unverified'}
    state = await harness.controller.reconcile(task_id)
    assert state['revoked'] and state['slot_held'] and state['cleanup_pending']
    assert state['state'] == 'recovery_required'


async def test_first_failure_survives_reconcile_restart_and_expiry(harness, monkeypatch):
    task_id, original = await harness.failed_prepare()
    first = (original['first_failure_code'], original['first_failure_phase'])
    harness.helper.unsent_changes = {'unsent_context_verified': False, 'error_code': 'fresh_context_unverified'}
    await harness.controller.reconcile(task_id)
    harness.restore()
    assert tuple(harness.controller.status(task_id)[key] for key in ('first_failure_code', 'first_failure_phase')) == first
    from gemini_workspace_mcp import host_control
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    monkeypatch.setattr(host_control, 'now', lambda: future)
    harness.controller._expire()
    state = harness.public(harness.controller.status(task_id))
    assert state['revoked'] and state['slot_held']
    assert (state['first_failure_code'], state['first_failure_phase']) == first
    assert state['error_code'] != first[0]


async def test_legacy_null_admission_needs_bound_empty_context_after_migration(harness):
    task_id, _ = await harness.failed_prepare()
    harness.make_legacy_snapshot(task_id)
    state = harness.controller.status(task_id)
    assert state['state'] == 'recovery_required' and state['receipt_id'] is None and state['slot_held']
    harness.helper.unsent_changes = {'unsent_draft_present': True, 'cleanup_verified': False}
    assert (await harness.controller.reconcile(task_id))['slot_held']
    harness.restore()
    harness.helper.unsent_changes = {}
    recovered = harness.public(await harness.controller.reconcile(task_id))
    assert recovered['state'] == 'failed' and recovered['revoked'] and not recovered['slot_held']
    assert recovered['recovery_basis'] and harness.calls('send') == 0


@pytest.mark.parametrize('contradiction', ['event', 'send_marker', 'receipt_file', 'sending', 'running', 'submission_unknown'])
async def test_legacy_contradictions_survive_restart_and_forbid_unsent_recovery(harness, contradiction):
    task_id, _ = await harness.failed_prepare()
    if contradiction == 'event':
        harness.store.report(task_id, task_id, 'report-1', 'completed', '2026-12-01T00:00:00Z', 'Synthetic contradictory worker event')
    elif contradiction == 'send_marker':
        (harness.policy.private_dir / task_id / 'native-receipt.attempts').write_text('1')
    elif contradiction == 'receipt_file':
        receipt = harness.policy.private_dir / task_id / 'native-receipt.json'
        receipt.write_text(json.dumps({'state': 'submitted', 'submitted': True}))
        receipt.chmod(0o600)
    state = contradiction if contradiction in ('sending', 'running', 'submission_unknown') else 'recovery_required'
    harness.make_legacy_snapshot(task_id, state=state)
    result = harness.public(await harness.controller.reconcile(task_id))
    assert result['slot_held'] and not result['revoked']
    assert harness.calls('inspect_unsent') == harness.calls('send') == 0


@pytest.mark.parametrize('admission,receipt', [(True, None), (True, 'recorded-receipt'), (None, 'legacy-recorded-receipt')])
async def test_admitted_or_recorded_receipt_never_uses_unsent_even_when_file_missing(harness, admission, receipt):
    task_id, _ = await harness.failed_prepare()
    with harness.store.connect() as db:
        db.execute('UPDATE host_jobs SET send_admitted=?,receipt_id=? WHERE task_id=?', (admission, receipt, task_id))
    assert not (harness.policy.private_dir / task_id / 'native-receipt.json').exists()
    harness.restore()
    state = harness.public(await harness.controller.reconcile(task_id))
    assert state['slot_held']
    assert harness.calls('inspect_unsent') == 0


async def test_successful_prepare_persists_admission_before_entering_sender(harness):
    task_id = harness.create()
    harness.helper.prepare_result = {'preparation_verified': True, 'submitted': False,
                                     'receipt_id': 'durable-receipt', 'native_phase': 'prepared'}
    harness.helper.send_gate = asyncio.Event()
    pending = harness.spawn(harness.controller.submit(task_id, 'submit-1'))
    for _ in range(50):
        if harness.calls('send'):
            break
        await asyncio.sleep(.005)
    state = harness.controller.status(task_id)
    assert harness.calls('send') == 1
    assert state['receipt_id'] == 'durable-receipt' and state['send_admitted'] is True
    assert state['native_phase'] == 'send_admitted'
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    harness.restore()
    state = await harness.controller.reconcile(task_id)
    assert state['slot_held'] and state['send_admitted'] is True
    assert harness.calls('inspect_unsent') == 0


async def test_concurrent_reconcile_reserves_one_inspection_and_rechecks_external_revoke(harness):
    task_id, original = await harness.failed_prepare()
    harness.helper.unsent_gate = asyncio.Event()
    pending = harness.spawn(harness.controller.reconcile(task_id))
    await asyncio.wait_for(harness.helper.unsent_entered.wait(), 1)
    duplicate = await harness.controller.reconcile(task_id)
    assert duplicate['slot_held'] and harness.calls('inspect_unsent') == 1
    harness.store.revoke(task_id)
    harness.helper.unsent_gate.set()
    result = harness.public(await pending)
    assert result['state'] == 'cancelled' and result['revoked'] and not result['slot_held']
    assert result['first_failure_code'] == original['first_failure_code']
    assert harness.calls('inspect_unsent') == 1 and harness.calls('send') == 0


@pytest.mark.parametrize('contradiction', ['send_admitted', 'send_marker', 'event', 'slot'])
async def test_late_empty_result_cannot_override_changed_admission_or_slot(harness, contradiction):
    task_id, _ = await harness.failed_prepare()
    other = harness.create('create-2')
    harness.helper.unsent_gate = asyncio.Event()
    pending = harness.spawn(harness.controller.reconcile(task_id))
    await asyncio.wait_for(harness.helper.unsent_entered.wait(), 1)
    with harness.store.connect() as db:
        if contradiction == 'send_admitted':
            db.execute('UPDATE host_jobs SET send_admitted=1 WHERE task_id=?', (task_id,))
        elif contradiction == 'slot':
            db.execute('UPDATE host_slot SET task_id=? WHERE task_id=?', (other, task_id))
    if contradiction == 'send_marker':
        (harness.policy.private_dir / task_id / 'native-receipt.attempts').write_text('1')
    if contradiction == 'event':
        harness.store.report(task_id, task_id, 'late-report', 'completed', '2026-12-01T00:00:00Z', 'Contradictory late report')
    harness.helper.unsent_gate.set()
    state = harness.public(await pending)
    assert state['state'] == 'recovery_required' and not state['revoked']
    with harness.store.connect() as db:
        assert db.execute('SELECT task_id FROM host_slot').fetchone()[0] == (other if contradiction == 'slot' else task_id)
    assert harness.calls('send') == 0


async def test_prepared_but_not_admitted_cancellation_requires_unsent_inspection(harness):
    task_id = harness.create()
    harness.helper.prepare_result = {'preparation_verified': True, 'submitted': False,
                                     'receipt_id': 'prepared-not-sent', 'native_phase': 'prepared'}
    harness.helper.prepare_gate = asyncio.Event()
    pending = harness.spawn(harness.controller.submit(task_id, 'submit-1'))
    for _ in range(50):
        if harness.calls('prepare'):
            break
        await asyncio.sleep(.005)
    cancelled = await harness.controller.cancel(task_id)
    assert cancelled['revoked'] and cancelled['slot_held']
    harness.helper.prepare_gate.set()
    prepared = await pending
    assert prepared['send_admitted'] is False and prepared['receipt_id'] == 'prepared-not-sent'
    assert prepared['slot_held'] and harness.calls('send') == 0
    recovered = await harness.controller.reconcile(task_id)
    assert recovered['state'] == 'cancelled' and recovered['revoked'] and not recovered['slot_held']
    assert harness.calls('inspect_unsent') == 1 and harness.calls('send') == 0


@pytest.mark.parametrize('missing', ['preparation_no_effect', 'ui_mutation_possible', 'unsent_verified', 'send_attempted'])
async def test_partial_no_effect_metadata_cannot_release_slot(harness, missing):
    task_id = harness.create()
    evidence = {'preparation_verified': False, 'submitted': False, 'native_phase': 'prepare_new',
                'preparation_no_effect': True, 'ui_mutation_possible': False,
                'unsent_verified': True, 'send_attempted': False,
                'state': 'blocked', 'error_code': 'accessibility_permission_required'}
    del evidence[missing]
    harness.helper.prepare_result = evidence
    state = await harness.controller.submit(task_id, 'submit-1')
    assert state['slot_held'] and not state['revoked'] and state['cleanup_pending']
    assert harness.calls('send') == harness.calls('inspect_unsent') == 0


async def test_prepare_evidence_persists_only_safe_normalized_metadata(harness):
    task_id = harness.create()
    token = harness.tokens[0]
    harness.helper.prepare_result.update(raw_stdout=token, content=token, error_detail=token)
    result = harness.public(await harness.controller.submit(task_id, 'submit-1'))
    assert result['first_failure_code'] == 'draft_identity_unknown'
    with harness.store.connect() as db:
        record = db.execute('SELECT prepare_evidence FROM host_jobs WHERE task_id=?', (task_id,)).fetchone()[0]
    no_secret(record, harness.tokens)
    evidence = json.loads(record)
    assert not {'raw_stdout', 'content', 'error_detail'} & set(evidence)
    assert evidence['native_phase'] == 'prepare' and evidence['ui_mutation_possible'] is True
