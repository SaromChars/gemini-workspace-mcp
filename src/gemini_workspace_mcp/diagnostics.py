"""Bounded payload-free resident diagnostics; failures never affect MCP execution."""
import asyncio
import contextvars
import hashlib
import json
import queue
import re
import sqlite3
import sys
import threading
import time
import uuid
from contextlib import contextmanager

from .policy import Fault

MAX_PENDING = 64
MAX_EVENTS = 1024
MAX_FRAME = 8 * 1024 * 1024
_METHODS = frozenset({'initialize', 'ping', 'tools/list', 'tools/call', 'notifications/initialized',
                      'notifications/cancelled', 'resources/list', 'prompts/list'})
_TOOLS = frozenset({'task_info', 'workspace_list', 'workspace_search', 'workspace_read', 'workspace_write',
                    'task_report', 'task_events', 'task_wait', 'host_task_create', 'host_task_submit',
                    'host_task_advance', 'host_task_status', 'host_task_wait', 'host_task_result',
                    'host_task_read', 'host_task_accept', 'host_task_cancel', 'host_task_reconcile'})
_FAULTS = frozenset({'invalid_input', 'unauthorized', 'revoked', 'expired', 'task_mismatch', 'dedup_conflict',
                     'unknown_task', 'read_only', 'invalid_path', 'invalid_root', 'root_changed', 'unknown_root',
                     'write_conflict', 'file_too_large', 'not_found', 'not_regular', 'hardlink_denied',
                     'permission_denied', 'unsafe_path', 'storage_error', 'io_error', 'secret_in_payload',
                     'resident_proxy_unavailable', 'resident_invalid_response', 'resident_incomplete_frame',
                     'resident_frame_too_large', 'resident_peer_unverified', 'resident_peer_denied',
                     'resident_socket_changed', 'timeout', 'cancelled', 'ok'})
_HANDLER_PHASES = frozenset({'handler_start', 'handler_end', 'handler_cancel', 'report_begin', 'report_locked', 'report_commit'})
_TRANSPORT_PHASES = frozenset({'received', 'forwarded', 'response_received', 'response_sent', 'input_eof',
                               'output_eof', 'session_closed', 'transport_error'})
_ALIAS = re.compile(r'gwmcp_[0-9a-f]{32}_write\Z')
_ACTIVE = contextvars.ContextVar('gwmcp_diagnostic_span', default=None)


class QueueWriter:
    """One bounded nonblocking queue feeding a daemon, optionally an injected sink."""
    def __init__(self, sink=None, *, capacity=256):
        if type(capacity) is not int or capacity < 1:
            raise ValueError('capacity must be positive')
        self._queue = queue.Queue(maxsize=capacity)
        self._sink = sink
        self._thread = threading.Thread(target=self._run, name='gwmcp-diagnostics', daemon=True)
        self._thread.start()

    def put(self, record):
        try:
            line = json.dumps(record, ensure_ascii=True, separators=(',', ':')) + '\n'
            if len(line) > 1024:
                return False
            self._queue.put_nowait(line)
            return True
        except Exception:
            return False

    def _run(self):
        while True:
            line = self._queue.get()
            try:
                sink = self._sink if self._sink is not None else sys.stderr
                sink.write(line)
                sink.flush()
            except Exception:
                pass
            finally:
                self._queue.task_done()


_writer = None
_writer_lock = threading.Lock()


def _enqueue(record):
    global _writer
    try:
        if _writer is None:
            with _writer_lock:
                if _writer is None:
                    _writer = QueueWriter()
        return _writer.put(record)
    except Exception:
        return False


def fault_code(value):
    """Map only fixed codes or exception classes; never stringify exceptions."""
    if isinstance(value, Fault):
        value = value.code
    elif isinstance(value, asyncio.CancelledError):
        return 'cancelled'
    elif isinstance(value, TimeoutError):
        return 'timeout'
    elif isinstance(value, sqlite3.Error):
        return 'storage_error'
    elif isinstance(value, OSError):
        return 'io_error'
    if isinstance(value, str) and value in _FAULTS:
        return value
    return 'other_fault'


def _tool(value):
    if isinstance(value, str):
        if value in _TOOLS:
            return value
        if _ALIAS.fullmatch(value):
            return 'installation_write'
    return 'other'


def _id_hash(value):
    if type(value) is int:
        value, kind = str(value), b'i:'
    elif isinstance(value, str):
        kind = b's:'
    else:
        return None
    try:
        raw = value.encode('utf-8')
    except UnicodeError:
        return None
    if len(raw) > 128 or b'gwmcp_' in raw.lower():
        return None
    return hashlib.sha256(kind + raw).hexdigest()[:16]


def _decode(frame):
    try:
        if not isinstance(frame, bytes) or len(frame) > MAX_FRAME:
            return {}
        value = json.loads(frame)
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return {}


class Span:
    def __init__(self, session, method, tool, correlation, started):
        self._session = session
        self._method, self._tool, self._correlation, self._started = method, tool, correlation, started

    def emit(self, phase, fault='ok'):
        try:
            phase = phase if phase in _HANDLER_PHASES else 'other'
            self._session._record(phase, self._method, self._tool, self._correlation, self._started, fault)
        except Exception:
            pass


class TraceSession:
    """Independent, capped correlation state; request identifiers are never kept."""
    def __init__(self, scope):
        if scope not in ('backend', 'proxy'):
            raise ValueError('invalid trace scope')
        self.scope = scope
        self.session = uuid.uuid4().hex
        self._started = time.monotonic()
        self._pending = {}
        self._events = 0
        self._lock = threading.RLock()

    def _record(self, phase, method='other', tool='other', correlation=None, started=None, fault='ok'):
        try:
            with self._lock:
                if self._events >= MAX_EVENTS:
                    return
                self._events += 1
                record = {'event': 'mcp_trace', 'scope': self.scope, 'session': self.session,
                          'phase': phase, 'method': method if method in _METHODS else 'other',
                          'tool': tool if tool in _TOOLS or tool == 'installation_write' else 'other',
                          'id_hash': correlation, 'elapsed_ms': max(0, int((time.monotonic() - (started if started is not None else self._started)) * 1000)),
                          'fault': fault_code(fault)}
            _enqueue(record)
        except Exception:
            pass

    def _frame(self, phase, frame, *, add=False, remove=False):
        try:
            value = _decode(frame)
            correlation = _id_hash(value.get('id'))
            method = value.get('method')
            method = method if isinstance(method, str) and method in _METHODS else 'other'
            params = value.get('params')
            tool = _tool(params.get('name')) if method == 'tools/call' and isinstance(params, dict) else 'other'
            with self._lock:
                if add and correlation is not None and correlation not in self._pending and len(self._pending) < MAX_PENDING:
                    self._pending[correlation] = (method, tool, time.monotonic())
                found = self._pending.get(correlation) if correlation is not None else None
                if found is not None:
                    method, tool, started = found
                else:
                    started = self._started
                if remove and correlation is not None:
                    self._pending.pop(correlation, None)
            self._record(phase, method, tool, correlation, started)
        except Exception:
            pass

    def received(self, frame):
        self._frame('received', frame, add=True)

    def forwarded(self, frame):
        self._frame('forwarded', frame)

    def response_received(self, frame):
        self._frame('response_received', frame)

    def sent(self, frame):
        self._frame('response_sent', frame, remove=True)

    def transport(self, phase, fault='ok'):
        self._record(phase if phase in _TRANSPORT_PHASES else 'other', fault=fault)

    def handler(self, name, request_id):
        try:
            correlation = _id_hash(request_id)
            with self._lock:
                pending = self._pending.get(correlation) if correlation is not None else None
            method, tool, started = pending if pending else ('tools/call', _tool(name), time.monotonic())
            return Span(self, method, tool, correlation, started)
        except Exception:
            return Span(self, 'other', 'other', None, self._started)


@contextmanager
def bind_span(span):
    token = _ACTIVE.set(span)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def report_phase(phase):
    try:
        span = _ACTIVE.get()
        if span is not None and phase in {'report_begin', 'report_locked', 'report_commit'}:
            span.emit(phase)
    except Exception:
        pass
