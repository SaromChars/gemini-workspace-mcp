import asyncio
import json
import sqlite3
import threading
import time

import pytest

from gemini_workspace_mcp import diagnostics as d
from gemini_workspace_mcp.policy import Fault


def frame(value):
    return json.dumps(value).encode()


def test_full_trace_correlates_without_leaking_payload(monkeypatch):
    events = []
    monkeypatch.setattr(d, '_enqueue', lambda event: events.append(event.copy()))
    token = 'gwmcp_' + 'a' * 43
    request_id = 'unique-client-id'
    request = {'jsonrpc': '2.0', 'id': request_id, 'method': 'tools/call',
               'params': {'name': 'task_report', 'arguments': {'capability': token, 'task_id': 'private-task',
                                                               'summary': 'secret business text', 'path': '/private/path'}}}
    session = d.TraceSession('backend')
    session.received(frame(request))
    span = session.handler('task_report', request_id)
    with d.bind_span(span):
        span.emit('handler_start')
        d.report_phase('report_begin')
        d.report_phase('report_locked')
        d.report_phase('report_commit')
        span.emit('handler_end')
    session.sent(frame({'jsonrpc': '2.0', 'id': request_id, 'result': {'content': 'secret business text'}}))
    assert [e['phase'] for e in events] == ['received', 'handler_start', 'report_begin', 'report_locked', 'report_commit', 'handler_end', 'response_sent']
    assert len({e['id_hash'] for e in events}) == 1 and len(events[0]['id_hash']) == 16
    assert all(e['method'] == 'tools/call' and e['tool'] == 'task_report' for e in events)
    assert all(e['elapsed_ms'] >= 0 and e['fault'] == 'ok' for e in events)
    all_text = json.dumps(events)
    for secret in [token, request_id, 'private-task', 'secret business text', '/private/path']:
        assert secret not in all_text


def test_proxy_and_unknown_names_are_fixed(monkeypatch):
    events = []
    monkeypatch.setattr(d, '_enqueue', lambda event: events.append(event.copy()))
    session = d.TraceSession('proxy')
    alias = 'gwmcp_' + '1' * 32 + '_write'
    request = frame({'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': alias}})
    session.received(request); session.forwarded(request)
    session.response_received(frame({'jsonrpc': '2.0', 'id': 7, 'result': {}}))
    session.sent(frame({'jsonrpc': '2.0', 'id': 7, 'result': {}}))
    assert all(e['tool'] == 'installation_write' for e in events)
    assert [e['phase'] for e in events] == ['received', 'forwarded', 'response_received', 'response_sent']
    session.received(frame({'id': 8, 'method': '/unknown/private', 'params': {'name': '/private/user-tool'}}))
    session.transport('/private/phase', '/private/error')
    assert events[-2]['method'] == 'other' and events[-2]['tool'] == 'other'
    assert events[-1]['phase'] == 'other' and events[-1]['fault'] == 'other_fault'
    assert '/private/' not in json.dumps(events) and alias not in json.dumps(events)


@pytest.mark.parametrize('request_id', ['gwmcp_' + 'b' * 43, 'prefix-GWMCP_secret', 'x' * 129, True, None, [], {}])
def test_unusable_ids_are_not_hashed(monkeypatch, request_id):
    events = []
    monkeypatch.setattr(d, '_enqueue', lambda event: events.append(event.copy()))
    session = d.TraceSession('backend')
    session.received(frame({'id': request_id, 'method': 'tools/call', 'params': {'name': 'task_report'}}))
    assert events[0]['id_hash'] is None and len(session._pending) == 0


def test_scalar_id_type_and_session_isolation(monkeypatch):
    events = []
    monkeypatch.setattr(d, '_enqueue', lambda event: events.append(event.copy()))
    session = d.TraceSession('backend')
    session.received(frame({'id': 1, 'method': 'tools/call', 'params': {'name': 'task_report'}}))
    session.received(frame({'id': '1', 'method': 'tools/call', 'params': {'name': 'task_info'}}))
    assert events[0]['id_hash'] != events[1]['id_hash']
    assert d.TraceSession('backend').session != session.session
    assert session.handler('task_report', 1)._tool == 'task_report'
    assert session.handler('task_info', '1')._tool == 'task_info'


def test_caps_and_malformed_are_safe(monkeypatch):
    events = []
    monkeypatch.setattr(d, '_enqueue', lambda event: events.append(event.copy()))
    session = d.TraceSession('backend')
    for i in range(100):
        session.received(frame({'id': i, 'method': 'tools/call', 'params': {'name': 'task_report'}}))
    assert len(session._pending) == d.MAX_PENDING
    session.received(b'{"secret":"/private/path"')
    for _ in range(1100):
        session.transport('session_closed')
    assert len(events) == d.MAX_EVENTS and session._events == d.MAX_EVENTS
    assert '/private/path' not in json.dumps(events)


def test_fault_codes_and_context_cleanup(monkeypatch):
    events = []
    monkeypatch.setattr(d, '_enqueue', lambda event: events.append(event.copy()))
    assert d.fault_code(Fault('revoked', 'private exception detail')) == 'revoked'
    assert d.fault_code(Fault('/secret/unknown', 'private exception detail')) == 'other_fault'
    assert d.fault_code(sqlite3.OperationalError('/private/path')) == 'storage_error'
    assert d.fault_code(asyncio.CancelledError()) == 'cancelled'
    assert d.fault_code(TimeoutError('/private/path')) == 'timeout'
    session = d.TraceSession('backend')
    span = session.handler('task_report', 7)
    with pytest.raises(RuntimeError):
        with d.bind_span(span):
            d.report_phase('report_begin')
            raise RuntimeError('sensitive')
    d.report_phase('report_commit')
    assert [e['phase'] for e in events] == ['report_begin']
    assert '/private/' not in json.dumps(events)


def test_blocked_sink_drops_without_blocking_callers():
    entered, release = threading.Event(), threading.Event()
    class BlockedSink:
        def write(self, value):
            entered.set()
            release.wait(5)
        def flush(self):
            pass
    writer = d.QueueWriter(BlockedSink(), capacity=1)
    try:
        assert writer.put({'a': 'first'})
        assert entered.wait(2)
        assert writer.put({'a': 'second'})
        start = time.monotonic()
        assert sum(writer.put({'a': 'overflow'}) for _ in range(500)) == 0
        assert time.monotonic() - start < 1
    finally:
        release.set()


def test_diagnostic_failures_do_not_affect_execution(monkeypatch):
    def broken(_): raise RuntimeError('do not leak')
    monkeypatch.setattr(d, '_enqueue', broken)
    session = d.TraceSession('backend')
    session.received(b'bad JSON')
    with d.bind_span(session.handler('task_report', 1)):
        d.report_phase('report_begin')
    session.transport('session_closed')
