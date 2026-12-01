"""Host report summaries derive from durable events, independently of native state."""
import json
import sys
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import contextmanager

import pytest

from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store
from .test_host_control import FakeHelper, FakePolicy
from .test_host_stdio import call, session, setup
from .test_persistent import no_secret


NO_REPORT = {'event_count': 0, 'latest_cursor': 0, 'latest_kind': None, 'delivery_status': 'no_report'}


class ReportingFixture:
    def __init__(self, base):
        self.store = Store(base / 'control')
        self.policy = FakePolicy(base)
        self.helper = FakeHelper()
        self.controller = HostController(self.store, self.policy, self.helper)

    def create(self, key='reporting-1'):
        return self.controller.create(key, 'Read the generated input and report.', {'work': str(self.policy.root)},
                                      'read_write', 300, 'reporting-origin')

    def report(self, task_id, key='event-1', kind='completed', observed='2026-12-01T00:00:00Z'):
        return self.store.report(task_id, task_id, key, kind, observed, 'Generated report for host-summary tests.')

    def summary(self, task_id):
        return self.controller.status(task_id)['reporting']


def expected(events, *, received=False):
    latest = events[-1]
    return {'event_count': len(events), 'latest_cursor': latest['cursor'], 'latest_kind': latest['kind'],
            'delivery_status': 'host_received' if received else 'pending_pickup'}


@pytest.fixture
def reporting(tmp_path):
    return ReportingFixture(tmp_path)


async def test_native_stopped_without_any_report_remains_no_report(reporting):
    queued = reporting.create()
    assert queued['reporting'] == NO_REPORT
    task_id = queued['task_id']
    running = await reporting.controller.submit(task_id, 'submit-1')
    assert running['state'] == 'running' and running['reporting'] == NO_REPORT
    reporting.helper.status_result = {'stop_verified': True, 'receipt_id': running['receipt_id'],
                                     'conversation_id': running['conversation_id']}
    stopped = await reporting.controller.reconcile(task_id)
    assert stopped['state'] == 'stopped' and not stopped['slot_held']
    assert stopped['reporting'] == NO_REPORT
    assert reporting.controller.result(task_id)['events'] == []


@pytest.mark.parametrize('kind', ['completed', 'failed', 'blocked'])
async def test_report_kind_is_preserved_without_ending_native_activity(reporting, kind):
    task_id = reporting.create()['task_id']
    await reporting.controller.submit(task_id, 'submit-1')
    event = reporting.report(task_id, kind=kind)
    state = reporting.controller.status(task_id)
    assert state['reporting'] == expected([event])
    assert state['state'] == 'running' and state['slot_held']
    assert not state['revoked'] and not state['agent_resumed']
    if kind != 'completed':
        assert state['reporting']['latest_kind'] != 'completed'
    assert [name for name, _ in reporting.helper.calls] == ['prepare', 'send']


async def test_only_latest_cursor_and_its_receipt_determine_delivery_summary(reporting):
    task_id = reporting.create()['task_id']
    first = reporting.report(task_id, 'first', 'completed', '2026-12-01T02:00:00Z')
    accepted_first = reporting.controller.accept(task_id, first['cursor'], {'verified': 'first'}, revoke=False)
    assert accepted_first['reporting'] == expected([first], received=True)
    # Observation timestamps are model claims; insertion cursor defines latest.
    second = reporting.report(task_id, 'second', 'failed', '2026-12-01T01:00:00Z')
    third = reporting.report(task_id, 'third', 'blocked', '2026-12-01T00:00:00Z')
    assert reporting.summary(task_id) == expected([first, second, third])
    accepted_old = reporting.controller.accept(task_id, second['cursor'], {'verified': 'second'}, revoke=False)
    assert accepted_old['host_received'] is True
    assert accepted_old['reporting'] == expected([first, second, third])
    accepted_latest = reporting.controller.accept(task_id, third['cursor'], {'verified': 'third'}, revoke=False)
    assert accepted_latest['reporting'] == expected([first, second, third], received=True)
    fourth = reporting.report(task_id, 'fourth', 'completed')
    assert reporting.summary(task_id) == expected([first, second, third, fourth])
    await reporting.controller.cancel(task_id)
    assert reporting.summary(task_id) == expected([first, second, third, fourth])


async def test_accepted_revoked_history_retains_summary_across_restart_and_pagination(reporting):
    task_id = reporting.create()['task_id']
    first = reporting.report(task_id, 'first', 'blocked')
    latest = reporting.report(task_id, 'latest', 'completed')
    accepted = reporting.controller.accept(task_id, latest['cursor'], {'verified': True}, revoke=True)
    assert accepted['revoked'] and accepted['reporting'] == expected([first, latest], received=True)
    reporting.controller = HostController(Store(reporting.store.directory), reporting.policy, reporting.helper)
    result = reporting.controller.result(task_id, after=latest['cursor'], limit=1)
    assert result['events'] == [] and result['revoked']
    assert result['reporting'] == expected([first, latest], received=True)
    waited = await reporting.controller.wait(task_id, after=latest['cursor'], timeout_seconds=.01)
    assert waited['timed_out'] and waited['reporting'] == expected([first, latest], received=True)
    history = reporting.controller.result(task_id, after=0, limit=1)
    assert history['events'][0]['cursor'] == first['cursor'] and history['has_more']
    assert history['reporting'] == expected([first, latest], received=True)


def test_unaccepted_report_does_not_become_received_when_revoked_or_restarted(reporting):
    task_id = reporting.create()['task_id']
    event = reporting.report(task_id, kind='failed')
    reporting.store.revoke(task_id)
    reporting.controller = HostController(Store(reporting.store.directory), reporting.policy, reporting.helper)
    state = reporting.controller.status(task_id)
    assert state['revoked'] and state['reporting'] == expected([event])


def test_summary_is_scoped_to_task_and_unrelated_receipts_do_not_change_it(reporting):
    first_task, second_task = reporting.create()['task_id'], reporting.create('reporting-2')['task_id']
    first = reporting.report(first_task, kind='blocked')
    second = reporting.report(second_task, kind='completed')
    assert second['cursor'] > first['cursor']
    reporting.controller.accept(second_task, second['cursor'], {'verified': True}, revoke=True)
    assert reporting.summary(first_task) == expected([first])
    assert reporting.summary(second_task) == expected([second], received=True)
    empty_task = reporting.create('reporting-3')['task_id']
    assert reporting.summary(empty_task) == NO_REPORT


def test_dedup_and_rejected_report_do_not_inflate_summary(reporting):
    task_id = reporting.create()['task_id']
    event = reporting.report(task_id, kind='blocked')
    duplicate = reporting.report(task_id, kind='blocked')
    assert duplicate['duplicate'] and duplicate['cursor'] == event['cursor']
    assert reporting.summary(task_id) == expected([event])
    with pytest.raises(Fault) as error:
        reporting.report(task_id, kind='completed')
    assert error.value.code == 'dedup_conflict'
    assert reporting.summary(task_id) == expected([event])


async def test_real_sdk_public_reporting_summary_tracks_worker_event_and_host_receipt(tmp_path):
    private, roots, policy = setup(tmp_path)
    control = tmp_path / 'control'
    script = '''
import sys
from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.host_policy import HostPolicy
from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.host_server import exclusive_host, create_host_server
from tests.test_host_stdio import ProtocolFakeNative
store = Store(sys.argv[1])
with exclusive_host(store):
    policy = HostPolicy.load(sys.argv[2], store)
    create_host_server(HostController(store, policy, ProtocolFakeNative())).run(transport='stdio')
'''
    async with session(sys.executable, ['-c', script, str(control), str(policy)]) as host, session(
            sys.executable, ['-m', 'gemini_workspace_mcp', '--state-dir', str(control), 'serve']) as worker:
        assert len((await host.list_tools()).tools) == 12
        job = await call(host, 'host_task_create', {'request_key': 'reporting-sdk', 'contract': 'Report generated fixture state.',
                         'roots': {'work': str(roots[0])}, 'mode': 'read_write', 'ttl_seconds': 300, 'origin_id': 'reporting-sdk'})
        task_id = job['task_id']
        assert job['reporting'] == NO_REPORT
        credential = json.loads((private / task_id / 'capability.json').read_text())
        auth = {'task_id': task_id, 'capability': credential['capability']}
        event = await call(worker, 'task_report', {**auth, 'dedup_key': 'blocked-1', 'kind': 'blocked',
                           'observed_at': '2026-12-01T00:00:00Z', 'summary': 'Generated fixture needs host input.'})
        pending = await call(host, 'host_task_status', {'task_id': task_id})
        assert pending['reporting'] == expected([event])
        received = await call(host, 'host_task_accept', {'task_id': task_id, 'cursor': event['cursor'],
                              'receipt': {'received': True}, 'revoke': True})
        assert received['reporting'] == expected([event], received=True) and received['revoked']
        result = await call(host, 'host_task_result', {'task_id': task_id, 'after': event['cursor']})
        assert result['events'] == [] and result['reporting'] == expected([event], received=True)
        no_secret([job, event, pending, received, result], [credential['capability']])


def test_receipt_file_alone_is_not_received_and_committed_receipt_survives_file_loss(reporting, monkeypatch):
    task_id = reporting.create()['task_id']
    event = reporting.report(task_id)
    original_ack = reporting.store.ack
    def interrupted_ack(*args, **kwargs):
        raise Fault('synthetic_ack_failure', 'Generated failure before receipt commit')
    monkeypatch.setattr(reporting.store, 'ack', interrupted_ack)
    with pytest.raises(Fault) as error:
        reporting.controller.accept(task_id, event['cursor'], {'verified': True}, revoke=False)
    assert error.value.code == 'synthetic_ack_failure'
    receipt_file = reporting.policy.private_dir / task_id / f"accept-{event['cursor']}.json"
    assert receipt_file.exists()
    assert reporting.summary(task_id) == expected([event])
    monkeypatch.setattr(reporting.store, 'ack', original_ack)
    received = reporting.controller.accept(task_id, event['cursor'], {'verified': True}, revoke=False)
    assert received['reporting'] == expected([event], received=True)
    receipt_file.unlink()  # Generated fixture only: reporting follows the committed DB receipt.
    assert reporting.summary(task_id) == expected([event], received=True)


def test_summary_is_one_consistent_snapshot_during_concurrent_first_report(reporting, monkeypatch):
    task_id = reporting.create()['task_id']
    writer = Store(reporting.store.directory)
    original_connect = reporting.store.connect
    submitted = []
    # Interleave an actual second connection's commit immediately after the
    # first event-related SELECT fetch. A multi-query summary could then mix
    # the empty latest row with the newly committed event count.
    with ThreadPoolExecutor(max_workers=1) as pool:
        class Cursor:
            def __init__(self, cursor):
                self.cursor = cursor
            def fetchone(self):
                row = self.cursor.fetchone()
                if not submitted:
                    future = pool.submit(writer.report, task_id, task_id, 'concurrent-first', 'completed',
                                         '2026-12-01T00:00:00Z', 'Generated concurrent event')
                    submitted.append(future)
                    try:
                        future.result(timeout=.2)
                    except FutureTimeout:
                        # An explicit read transaction is also a valid snapshot
                        # strategy; let it close before waiting for the writer.
                        pass
                return row
            def __getattr__(self, name):
                return getattr(self.cursor, name)
        class Connection:
            def __init__(self, db):
                self.db = db
            def execute(self, statement, *args):
                cursor = self.db.execute(statement, *args)
                normalized = ' '.join(statement.lower().split())
                return Cursor(cursor) if 'select' in normalized and 'from events' in normalized else cursor
            def __getattr__(self, name):
                return getattr(self.db, name)
        @contextmanager
        def interleaved_connect():
            with original_connect() as db:
                yield Connection(db)
        monkeypatch.setattr(reporting.store, 'connect', interleaved_connect)
        observed = reporting.summary(task_id)
        assert len(submitted) == 1
        committed = submitted[0].result(timeout=5)
    assert observed in (NO_REPORT, expected([committed]))
    assert reporting.summary(task_id) == expected([committed])
