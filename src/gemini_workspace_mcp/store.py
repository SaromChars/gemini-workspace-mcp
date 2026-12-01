"""Owner-only SQLite control plane, separate from workspace file permissions."""
import asyncio
import json
import os
import sqlite3
import stat
import sys
import time
import re
from datetime import timedelta
from contextlib import contextmanager
from pathlib import Path

from .policy import Fault, identifier, integer, now, seconds, text, timestamp
from .diagnostics import report_phase
from .capabilities import CredentialFile, new_token, token_digest, reject_secret, receipt_digest


def canonical(value) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'))


def overlap(a: Path, b: Path) -> bool:
    return a == b or a in b.parents or b in a.parents


def protected_paths() -> tuple[Path, ...]:
    """Never let a workspace edit the running service or its interpreter/dependencies."""
    return (Path(__file__).resolve().parent, Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve())


class Store:
    def __init__(self, state_dir: str | Path):
        raw = Path(state_dir).expanduser()
        if not raw.is_absolute():
            raise Fault('invalid_state', 'state directory must be absolute')
        # A dedicated state directory must be created by the trusted host.
        # Canonical ancestors allow standard macOS /tmp -> /private/tmp aliases.
        if raw.is_symlink():
            raise Fault('invalid_state', 'state directory must not be a symlink')
        raw.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory = raw.resolve(strict=True)
        info = self.directory.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise Fault('invalid_state', 'state directory must be owned by this user with mode 0700')
        self.path = self.directory / 'control.sqlite3'
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise Fault('invalid_state', 'control database must be an owner-only regular file')
        finally:
            os.close(fd)
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY, config TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    dedup_key TEXT NOT NULL, payload TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    UNIQUE(task_id, dedup_key)
                );
                CREATE TABLE IF NOT EXISTS host_directories (path TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS grants (
                    token_digest TEXT PRIMARY KEY, task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
                    credential_dir TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS receipts (
                    cursor INTEGER PRIMARY KEY REFERENCES events(cursor),
                    task_id TEXT NOT NULL REFERENCES tasks(task_id), receipt TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS staged_files (
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    root TEXT NOT NULL,
                    path TEXT NOT NULL,
                    content TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    expected_sha256 TEXT,
                    bytes INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (task_id, root, path)
                );
                CREATE TABLE IF NOT EXISTS task_tool_metrics (
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    tool_name TEXT NOT NULL,
                    call_count INTEGER NOT NULL DEFAULT 0,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    request_bytes INTEGER NOT NULL DEFAULT 0,
                    response_bytes INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (task_id, tool_name)
                );
            ''')

    def task_write_rules(self, task_id: str) -> list[dict]:
        """Return explicit native_write_rules from host_jobs if present, else empty list."""
        with self.connect() as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='host_jobs'").fetchone():
                return []
            row = db.execute('SELECT config FROM host_jobs WHERE task_id=?', (task_id,)).fetchone()
            if row is None:
                return []
            rules = json.loads(row['config']).get('native_write_rules')
            return list(rules) if isinstance(rules, list) else []

    def stage_file(self, task_id: str, root: str, path: str, content: str, content_sha256: str,
                   expected_sha256: str | None, byte_len: int) -> dict:
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(
                'INSERT INTO staged_files(task_id, root, path, content, content_sha256, expected_sha256, bytes, updated_at) '
                'VALUES(?,?,?,?,?,?,?,?) '
                'ON CONFLICT(task_id, root, path) DO UPDATE SET '
                'content=excluded.content, content_sha256=excluded.content_sha256, '
                'expected_sha256=excluded.expected_sha256, bytes=excluded.bytes, updated_at=excluded.updated_at',
                (task_id, root, path, content, content_sha256, expected_sha256, byte_len, now()),
            )
        return {'staged': True, 'root': root, 'path': path,
                'operation': 'create' if expected_sha256 is None else 'update',
                'sha256': content_sha256, 'bytes': byte_len}

    def staged_files(self, task_id: str) -> list[dict]:
        with self.connect() as db:
            rows = db.execute(
                'SELECT root, path, content, content_sha256, expected_sha256, bytes, updated_at '
                'FROM staged_files WHERE task_id=? ORDER BY root, path',
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_staged_file(self, task_id: str, root: str, path: str,
                           content_sha256: str | None = None, updated_at: str | None = None) -> int:
        with self.connect() as db:
            if content_sha256 is not None and updated_at is not None:
                cur = db.execute(
                    'DELETE FROM staged_files WHERE task_id=? AND root=? AND path=? '
                    'AND content_sha256=? AND updated_at=?',
                    (task_id, root, path, content_sha256, updated_at),
                )
            else:
                cur = db.execute('DELETE FROM staged_files WHERE task_id=? AND root=? AND path=?', (task_id, root, path))
            return cur.rowcount

    def record_tool_metric(self, task_id: str, tool_name: str, request_bytes: int,
                           response_bytes: int, is_error: bool = False) -> None:
        """Atomically accumulate per-task, per-tool MCP call counts and payload bytes."""
        req_b = max(0, int(request_bytes))
        resp_b = max(0, int(response_bytes))
        err_inc = 1 if is_error else 0
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(
                'INSERT INTO task_tool_metrics(task_id, tool_name, call_count, error_count, request_bytes, response_bytes, updated_at) '
                'VALUES(?,?,1,?,?,?,?) '
                'ON CONFLICT(task_id, tool_name) DO UPDATE SET '
                'call_count=task_tool_metrics.call_count+1, '
                'error_count=task_tool_metrics.error_count+excluded.error_count, '
                'request_bytes=task_tool_metrics.request_bytes+excluded.request_bytes, '
                'response_bytes=task_tool_metrics.response_bytes+excluded.response_bytes, '
                'updated_at=excluded.updated_at',
                (task_id, tool_name, err_inc, req_b, resp_b, now()),
            )

    def tool_metrics(self, task_id: str, *, db=None) -> dict:
        """Return accumulated MCP tool-call counts and UTF-8 payload bytes for a task."""
        query = (
            'SELECT tool_name, call_count, error_count, request_bytes, response_bytes '
            'FROM task_tool_metrics WHERE task_id=? ORDER BY tool_name'
        )
        if db is not None:
            rows = db.execute(query, (task_id,)).fetchall()
        else:
            with self.connect() as conn:
                rows = conn.execute(query, (task_id,)).fetchall()
        return {
            'total_calls': sum(r['call_count'] for r in rows),
            'total_errors': sum(r['error_count'] for r in rows),
            'total_request_bytes': sum(r['request_bytes'] for r in rows),
            'total_response_bytes': sum(r['response_bytes'] for r in rows),
            'by_tool': {
                r['tool_name']: {
                    'calls': r['call_count'],
                    'errors': r['error_count'],
                    'request_bytes': r['request_bytes'],
                    'response_bytes': r['response_bytes'],
                }
                for r in rows
            },
            'official_model_tokens': None,
            'official_model_tokens_note': (
                'Native Gemini Mac App does not expose server-side token usage; '
                'mcp_metrics records exact MCP tool-call counts and UTF-8 payload bytes only.'
            ),
        }

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    def _registration(self, db, task_id, roots, mode, expires_at, origin_host, origin_id):
        reject_secret([task_id, roots, mode, expires_at, origin_host, origin_id])
        identifier(task_id, 'task_id')
        identifier(origin_host, 'origin_host')
        text(origin_id, 'origin_id', 512)
        if mode not in ('read_only', 'read_write'):
            raise Fault('invalid_input', 'mode must be read_only or read_write')
        expires = timestamp(expires_at)
        if expires <= timestamp(now()):
            raise Fault('expired', 'registration deadline must be in the future')
        if not isinstance(roots, dict) or not 1 <= len(roots) <= 8:
            raise Fault('invalid_input', 'register 1..8 named roots')
        private_dirs = [Path(row[0]) for row in db.execute('SELECT credential_dir FROM grants UNION SELECT path FROM host_directories')]
        registered = {}
        for name, path in roots.items():
            identifier(name, 'root name')
            raw = Path(text(path, 'root path'))
            if not raw.is_absolute():
                raise Fault('invalid_input', 'root path must be absolute')
            root = raw.resolve(strict=True)
            info = root.stat()
            if not stat.S_ISDIR(info.st_mode):
                raise Fault('invalid_root', 'root must be a directory')
            if overlap(root, self.directory) or any(overlap(root, Path(r['path'])) for r in registered.values()):
                raise Fault('invalid_root', 'workspace roots must not overlap each other or the control directory')
            if any(overlap(root, protected) for protected in (*protected_paths(), *private_dirs)):
                raise Fault('invalid_root', 'workspace must not overlap service, Python runtime or host credentials')
            registered[name] = {'path': str(root), 'device': info.st_dev, 'inode': info.st_ino}
        return {'task_id': task_id, 'roots': registered, 'mode': mode,
                'expires_at': expires.isoformat(), 'origin': {'host': origin_host, 'id': origin_id}}

    def register(self, task_id: str, roots: dict[str, str], mode: str, expires_at: str,
                 origin_host: str, origin_id: str) -> dict:
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            config = self._registration(db, task_id, roots, mode, expires_at, origin_host, origin_id)
            existing = db.execute('SELECT config, revoked FROM tasks WHERE task_id=?', (task_id,)).fetchone()
            if existing:
                if existing['config'] != canonical(config) or existing['revoked']:
                    raise Fault('task_conflict', 'task registration is immutable; choose a new task_id')
            else:
                db.execute('INSERT INTO tasks(task_id, config, created_at) VALUES(?,?,?)',
                           (task_id, canonical(config), now()))
        return config

    def _host_directory(self, db, directory, roots=()):
        paths = [self.directory, *protected_paths(), *roots]
        for row in db.execute('SELECT config FROM tasks'):
            paths.extend(Path(root['path']) for root in json.loads(row[0])['roots'].values())
        if any(overlap(directory, path) for path in paths):
            raise Fault('invalid_credential_file', 'host credential directory must be separate from every workspace and runtime/control')

    def grant(self, task_id: str, roots: dict[str, str], mode: str, expires_at: str,
              origin_host: str, origin_id: str, capability_file: str) -> dict:
        credential = CredentialFile(capability_file)
        committed = False
        try:
            with self.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                config = self._registration(db, task_id, roots, mode, expires_at, origin_host, origin_id)
                if timestamp(config['expires_at']) > timestamp(now()) + timedelta(hours=24):
                    raise Fault('invalid_expiry', 'capability lifetime must not exceed 24 hours')
                if db.execute('SELECT 1 FROM tasks WHERE task_id=?', (task_id,)).fetchone():
                    raise Fault('task_conflict', 'grant requires a new task_id')
                self._host_directory(db, credential.directory, [Path(r['path']) for r in config['roots'].values()])
                config['authorization_mode'] = 'capability'
                token = new_token()
                db.execute('INSERT INTO tasks(task_id,config,created_at) VALUES(?,?,?)',
                           (task_id, canonical(config), now()))
                db.execute('INSERT INTO grants(token_digest,task_id,credential_dir,created_at) VALUES(?,?,?,?)',
                           (token_digest(token), task_id, str(credential.directory), now()))
                db.execute('INSERT OR IGNORE INTO host_directories(path) VALUES(?)', (str(credential.directory),))
                credential.write({'task_id': task_id, 'capability': token,
                                  'expires_at': config['expires_at'], 'origin': config['origin']})
            committed = True
            return {**config, 'capability_file': str(credential.path), 'capability_issued': True}
        finally:
            credential.close(abort=not committed)

    def authorize(self, task_id: str, capability: str) -> dict:
        digest = token_digest(capability)
        if not isinstance(task_id, str):
            raise Fault('unauthorized', 'a valid capability for this task is required')
        with self.connect() as db:
            row = db.execute('SELECT task_id FROM grants WHERE token_digest=?', (digest,)).fetchone()
        if row is None or row['task_id'] != task_id:
            raise Fault('unauthorized', 'a valid capability for this task is required')
        task = self.task(task_id)
        if task.get('authorization_mode') != 'capability':
            raise Fault('unauthorized', 'a valid capability for this task is required')
        return task

    def ack(self, task_id: str, cursor: int, receipt_file: str, expected_sha256: str, *, revoke=False) -> dict:
        identifier(task_id, 'task_id')
        integer(cursor, 'cursor', 1, 2**63 - 1)
        if not isinstance(expected_sha256, str) or not re.fullmatch('[0-9a-f]{64}', expected_sha256):
            raise Fault('invalid_receipt', 'provide the lowercase SHA-256 of the saved receipt file')
        path, digest = receipt_digest(receipt_file)
        if digest != expected_sha256:
            raise Fault('receipt_conflict', 'receipt file digest does not match')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            task = self.task(task_id, active=False)
            for row in db.execute('SELECT config FROM tasks'):
                if any(overlap(path, Path(root['path'])) for root in json.loads(row[0])['roots'].values()):
                    raise Fault('invalid_receipt', 'receipt must be saved outside model workspace roots')
            if path == self.path:
                raise Fault('invalid_receipt', 'control database cannot serve as a receipt')
            if not db.execute('SELECT 1 FROM events WHERE task_id=? AND cursor=?', (task_id, cursor)).fetchone():
                raise Fault('unknown_event', 'event does not belong to this task')
            row = db.execute('SELECT receipt FROM receipts WHERE cursor=?', (cursor,)).fetchone()
            duplicate = row is not None
            if row:
                receipt = json.loads(row[0])
                if (receipt['receipt_file'], receipt['sha256']) != (str(path), digest):
                    raise Fault('receipt_conflict', 'event already has a different host receipt')
            else:
                receipt = {'task_id': task_id, 'event_cursor': cursor, 'receipt_file': str(path),
                           'sha256': digest, 'origin': task['origin'], 'acknowledged_at': now()}
                db.execute('INSERT INTO receipts(cursor,task_id,receipt) VALUES(?,?,?)',
                           (cursor, task_id, canonical(receipt)))
            if revoke:
                db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
        return {'task_id': task_id, 'cursor': cursor, 'receipt': receipt, 'host_received': True,
                'delivery_status': 'host_received', 'delivery_accepted': True, 'agent_resumed': False,
                'revoked': bool(revoke or task['revoked']), 'duplicate': duplicate}

    def task(self, task_id: str, *, active: bool = True) -> dict:
        identifier(task_id, 'task_id')
        with self.connect() as db:
            row = db.execute('SELECT config, revoked FROM tasks WHERE task_id=?', (task_id,)).fetchone()
        if row is None:
            raise Fault('unknown_task', 'task has not been registered by the host')
        config = json.loads(row['config'])
        config['revoked'] = bool(row['revoked'])
        if active:
            if config['revoked']:
                raise Fault('revoked', 'task permission was revoked')
            if timestamp(config['expires_at']) <= timestamp(now()):
                raise Fault('expired', 'task permission has expired')
        return config

    def revoke(self, task_id: str) -> dict:
        self.task(task_id, active=False)
        with self.connect() as db:
            db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
        return {'task_id': task_id, 'revoked': True}

    @staticmethod
    def event(row, task, receipt=None) -> dict:
        return {'cursor': row['cursor'], 'task_id': task['task_id'], 'dedup_key': row['dedup_key'],
                **json.loads(row['payload']), 'received_at': row['received_at'],
                'origin': task['origin'], 'event_stored': True,
                'delivery_status': 'host_received' if receipt else 'pending_pickup',
                'delivery_accepted': receipt is not None, 'agent_resumed': False,
                **({'receipt': receipt} if receipt is not None else {})}

    def report(self, bound_task: str, task_id: str, dedup_key: str, kind: str,
               observed_at: str, summary: str, needed_input: str = '', evidence: list[str] | None = None, *, _authorize=None) -> dict:
        if _authorize:
            _authorize()
        reject_secret([task_id, dedup_key, kind, observed_at, summary, needed_input, evidence])
        if task_id != bound_task:
            raise Fault('task_mismatch', 'report task_id must match the process-bound task')
        task = self.task(bound_task)
        identifier(dedup_key, 'dedup_key')
        if kind not in ('blocked', 'completed', 'failed'):
            raise Fault('invalid_input', 'kind must be blocked, completed, or failed')
        text(summary, 'summary', 8192)
        text(needed_input, 'needed_input', 4096, empty=True)
        if evidence is None:
            evidence = []
        if not isinstance(evidence, list) or len(evidence) > 32:
            raise Fault('invalid_input', 'evidence must be a list of up to 32 strings')
        for item in evidence:
            text(item, 'evidence', 2048)
        payload = canonical({'kind': kind, 'observed_at': timestamp(observed_at).isoformat(),
                             'summary': summary, 'needed_input': needed_input, 'evidence': evidence})
        with self.connect() as db:
            report_phase('report_begin')
            db.execute('BEGIN IMMEDIATE')
            report_phase('report_locked')
            # Recheck after acquiring the write transaction; revoke cannot pass this point concurrently.
            if _authorize:
                _authorize()
            self.task(bound_task)
            row = db.execute('SELECT * FROM events WHERE task_id=? AND dedup_key=?', (bound_task, dedup_key)).fetchone()
            duplicate = row is not None
            if row:
                if row['payload'] != payload:
                    raise Fault('dedup_conflict', 'dedup_key already refers to a different event payload')
            else:
                cursor = db.execute('INSERT INTO events(task_id,dedup_key,payload,received_at) VALUES(?,?,?,?)',
                                    (bound_task, dedup_key, payload, now())).lastrowid
                row = db.execute('SELECT * FROM events WHERE cursor=?', (cursor,)).fetchone()
            received = db.execute('SELECT receipt FROM receipts WHERE cursor=?', (row['cursor'],)).fetchone()
        # This stage means the SQLite context committed, not that a client received a response.
        report_phase('report_commit')
        return {**self.event(row, task, json.loads(received[0]) if received else None), 'duplicate': duplicate}

    def events(self, task_id: str, after: int = 0, limit: int = 50, *, active: bool = False, _authorize=None) -> dict:
        if _authorize:
            _authorize()
        task = self.task(task_id, active=active)
        integer(after, 'after', 0, 2**63 - 1)
        integer(limit, 'limit', 1, 100)
        with self.connect() as db:
            rows = db.execute('SELECT * FROM events WHERE task_id=? AND cursor>? ORDER BY cursor LIMIT ?',
                              (task_id, after, limit + 1)).fetchall()
            selected = rows[:limit]
            events = []
            for row in selected:
                received = db.execute('SELECT receipt FROM receipts WHERE cursor=?', (row['cursor'],)).fetchone()
                events.append(self.event(row, task, json.loads(received[0]) if received else None))
        return {'task_id': task_id, 'events': events,
                'next_cursor': selected[-1]['cursor'] if selected else after, 'has_more': len(rows) > limit}

    async def wait(self, task_id: str, after: int = 0, timeout_seconds: float = 30, *, active: bool = False, _authorize=None) -> dict:
        deadline = time.monotonic() + seconds(timeout_seconds)
        while True:
            result = self.events(task_id, after, active=active, _authorize=_authorize)
            remaining = deadline - time.monotonic()
            if result['events'] or remaining <= 0:
                return {**result, 'timed_out': not bool(result['events'])}
            await asyncio.sleep(min(0.1, remaining))
