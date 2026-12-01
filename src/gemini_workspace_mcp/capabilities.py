"""Bearer handling and private host files; never format credential values in errors."""
import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path

from .policy import Fault

TOKEN_PATTERN = re.compile(r'gwmcp_[A-Za-z0-9_-]{43}')


def token_digest(value):
    if not isinstance(value, str) or TOKEN_PATTERN.fullmatch(value) is None:
        raise Fault('unauthorized', 'a valid capability for this task is required')
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def new_token():
    return 'gwmcp_' + secrets.token_urlsafe(32)


def contains_secret(value):
    if isinstance(value, str):
        return TOKEN_PATTERN.search(value) is not None
    if isinstance(value, dict):
        return any(contains_secret(k) or contains_secret(v) for k, v in value.items())
    if isinstance(value, (tuple, list)):
        return any(contains_secret(v) for v in value)
    return False


def reject_secret(value):
    if contains_secret(value):
        raise Fault('secret_in_payload', 'capabilities are permitted only in the capability argument')


def redact(value):
    if isinstance(value, str):
        return TOKEN_PATTERN.sub('[REDACTED_CAPABILITY]', value)
    if isinstance(value, dict):
        return {redact(k): redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


class CredentialFile:
    """New owner-only file; abort removes only the inode created by this object."""
    def __init__(self, value):
        if not isinstance(value, (str, Path)):
            raise Fault('invalid_credential_file', 'provide an absolute path in a private host directory')
        raw = Path(value)
        reject_secret(str(raw))
        if not raw.is_absolute() or raw.name in ('', '.', '..') or raw.is_symlink() or raw.parent.is_symlink():
            raise Fault('invalid_credential_file', 'provide a new absolute credential file path')
        self.directory = raw.parent.resolve(strict=True)
        self.path = self.directory / raw.name
        self.fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(self.fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            os.close(self.fd)
            raise Fault('invalid_credential_file', 'credential directory must be owned by this user with mode 0700')
        self.identity = None

    def write(self, data):
        self.write_text(json.dumps(data, ensure_ascii=True) + '\n')

    def write_text(self, content):
        fd = os.open(self.path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=self.fd)
        os.fchmod(fd, 0o600)
        info = os.fstat(fd)
        self.identity = (info.st_dev, info.st_ino)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(self.fd)

    def close(self, *, abort=False):
        try:
            if abort and self.identity:
                try:
                    info = os.stat(self.path.name, dir_fd=self.fd, follow_symlinks=False)
                    if (info.st_dev, info.st_ino) == self.identity:
                        os.unlink(self.path.name, dir_fd=self.fd)
                except FileNotFoundError:
                    pass
        finally:
            os.close(self.fd)


def receipt_digest(path):
    raw = Path(path)
    reject_secret(str(raw))
    if not raw.is_absolute():
        raise Fault('invalid_receipt', 'receipt file must be absolute')
    resolved = raw.parent.resolve(strict=True) / raw.name
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
            raise Fault('invalid_receipt', 'receipt must be a single-link regular file up to 1 MiB')
        data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise Fault('invalid_receipt', 'receipt exceeds 1 MiB')
        try:
            reject_secret(data.decode('utf-8'))
        except UnicodeDecodeError as exc:
            raise Fault('invalid_receipt', 'receipt must be UTF-8 text') from exc
    return resolved, hashlib.sha256(data).hexdigest()


class AuthorizedStore:
    """Recheck this bearer at every Workspace and event authorization checkpoint."""
    def __init__(self, store, task_id, capability):
        self._store = store
        self._task_id = task_id
        self._capability = capability
        self.directory = store.directory
        self.check()

    def check(self):
        return self._store.authorize(self._task_id, self._capability)

    def task(self, task_id, *, active=True):
        if task_id != self._task_id:
            raise Fault('unauthorized', 'a valid capability for this task is required')
        return self.check()

    def report(self, *args, **kwargs):
        return self._store.report(*args, **kwargs, _authorize=self.check)

    def events(self, *args, **kwargs):
        return self._store.events(*args, **kwargs, _authorize=self.check)

    async def wait(self, *args, **kwargs):
        return await self._store.wait(*args, **kwargs, _authorize=self.check)

    def task_write_rules(self, task_id):
        if task_id != self._task_id:
            raise Fault('unauthorized', 'a valid capability for this task is required')
        self.check()
        return self._store.task_write_rules(task_id)

    def stage_file(self, task_id, root, path, content, content_sha256, expected_sha256, byte_len):
        if task_id != self._task_id:
            raise Fault('unauthorized', 'a valid capability for this task is required')
        self.check()
        return self._store.stage_file(task_id, root, path, content, content_sha256, expected_sha256, byte_len)
