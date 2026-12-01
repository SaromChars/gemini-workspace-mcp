"""Short-lived, private installation evidence; no UI, registry parsing, or trust inference."""
import hashlib
import json
import math
import os
import re
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from .capabilities import reject_secret
from .installation_tool import load_installation_tool
from .policy import Fault

MAX_ATTESTATION_BYTES = 128 * 1024
MAX_GUARD_BYTES = 64 * 1024 * 1024
MAX_HASH_SECONDS = 5.0
ROLES = {'worker_config', 'worker_module', 'native_registry', 'native_registry_wal', 'import_config'}
FIELDS = {'version', 'provenance_basis', 'server_observed', 'installation_id', 'canonical_tool',
          'observed_label', 'app_pid', 'app_version', 'issued_at_unix', 'expires_at_unix',
          'catalog_complete', 'guards'}
HASH = re.compile('[0-9a-f]{64}')
INSTALLATION = re.compile('[0-9a-f]{32}')


def _fail(code='approval_attestation_invalid'):
    raise Fault(code, 'native approval installation evidence is invalid or no longer current')


def _strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    def constant(_):
        raise ValueError()
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def _absolute_path(value):
    if (not isinstance(value, str) or not value or len(value.encode('utf-8')) > 4096
            or '\x00' in value or not value.startswith('/')
            or any(part in ('', '.', '..') for part in value.split('/')[1:])):
        _fail()
    return Path(value)


@contextmanager
def _parent(path):
    """Resolve every parent using no-follow directory descriptors."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for component in path.parts[1:-1]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _current_identity(path):
    with _parent(path) as fd:
        return _identity(os.stat(path.name, dir_fd=fd, follow_symlinks=False))


def _read_private(path):
    with _parent(path) as parent:
        info = os.fstat(parent)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            _fail()
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != os.getuid()
                    or stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= MAX_ATTESTATION_BYTES):
                _fail()
            data = stream.read(MAX_ATTESTATION_BYTES + 1)
            if len(data) > MAX_ATTESTATION_BYTES or _identity(os.fstat(stream.fileno())) != _identity(before):
                _fail()
    if _current_identity(path) != _identity(before):
        _fail()
    return data


def _time_check(expires, deadline):
    if expires is not None and time.time() >= expires:
        _fail('approval_attestation_expired')
    if time.monotonic() > deadline:
        _fail('approval_attestation_guard_timeout')


def _absent(path):
    # Missing ancestors are allowed only after every existing component has
    # passed the same no-follow traversal. A dangling symlink is never absent.
    try:
        with _parent(path) as parent:
            try:
                os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return
    except FileNotFoundError:
        return
    _fail('approval_attestation_guard_changed')


def _guard_hash(path, expires, deadline):
    with _parent(path) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_uid not in (0, os.getuid()) or stat.S_IMODE(before.st_mode) & 0o022
                    or before.st_size > MAX_GUARD_BYTES):
                _fail('approval_attestation_guard_changed')
            checksum = hashlib.sha256()
            read = 0
            while True:
                _time_check(expires, deadline)
                data = stream.read(min(65536, MAX_GUARD_BYTES - read + 1))
                if not data:
                    break
                read += len(data)
                if read > MAX_GUARD_BYTES:
                    _fail('approval_attestation_guard_changed')
                checksum.update(data)
            if _identity(os.fstat(stream.fileno())) != _identity(before):
                _fail('approval_attestation_guard_changed')
    if _current_identity(path) != _identity(before):
        _fail('approval_attestation_guard_changed')
    _time_check(expires, deadline)
    return checksum.hexdigest()


def _worker_module_path():
    return Path(__file__).with_name('persistent.py').resolve(strict=True)


def validate_attestation(path, expected_sha256, store=None, *, deadline=None):
    """Validate exact bytes and every local guard; return original fields plus _sha256.

    Registry/import files are only hashed, never parsed. This is the explicitly
    limited randomized installation identity basis, not a complete catalog or an
    observation of native server identity. App PID/version comparison is the
    caller/helper's responsibility.
    """
    deadline = min(time.monotonic() + MAX_HASH_SECONDS, deadline) if deadline is not None else time.monotonic() + MAX_HASH_SECONDS
    if time.monotonic() > deadline:
        _fail('approval_attestation_guard_timeout')
    try:
        path = _absolute_path(path)
        if not isinstance(expected_sha256, str) or not HASH.fullmatch(expected_sha256):
            _fail()
        raw = _read_private(path)
        checksum = hashlib.sha256(raw).hexdigest()
        if checksum != expected_sha256:
            _fail('approval_attestation_changed')
        record = _strict_json(raw)
        if not isinstance(record, dict) or set(record) != FIELDS:
            _fail()
        reject_secret(record)
        identity = record['installation_id']
        version = record['version']
        app_pid = record['app_pid']
        if (type(version) is not int or version not in (1, 2)
                or record['provenance_basis'] != 'randomized_installation_tool'
                or record['server_observed'] is not False or record['catalog_complete'] is not False
                or not isinstance(identity, str) or not INSTALLATION.fullmatch(identity)
                or record['canonical_tool'] != 'gwmcp_' + identity + '_write'
                or (version == 1 and (type(app_pid) is not int or app_pid <= 0))
                or (version == 2 and app_pid is not None and (type(app_pid) is not int or app_pid <= 0))
                or record['app_version'] != '1.150.3.1601'):
            _fail()
        label = record['observed_label']
        if (not isinstance(label, str) or not label.strip() or '\x00' in label
                or len(label.encode('utf-8')) > 512
                or re.search(r'(?<![A-Za-z0-9_])' + re.escape(identity) + r'(?![A-Za-z0-9_])',
                             label, flags=re.IGNORECASE | re.ASCII) is None):
            _fail()
        issued, expires = record['issued_at_unix'], record['expires_at_unix']
        if type(issued) not in (int, float) or not math.isfinite(issued) or issued > time.time():
            _fail()
        if version == 1:
            if type(expires) not in (int, float) or not math.isfinite(expires) or not 0 < expires - issued <= 900:
                _fail()
        elif expires is not None:
            if type(expires) not in (int, float) or not math.isfinite(expires) or expires <= issued:
                _fail()
        _time_check(expires, deadline)
        guards = record['guards']
        if not isinstance(guards, list) or not 5 <= len(guards) <= 64:
            _fail()
        roles, seen = set(), set()
        configs, modules = [], []
        for guard in guards:
            _time_check(expires, deadline)
            if (not isinstance(guard, dict) or set(guard) != {'role', 'path', 'state', 'sha256'}
                    or not isinstance(guard['role'], str) or guard['role'] not in ROLES):
                _fail()
            guarded = _absolute_path(guard['path'])
            if str(guarded) in seen:
                _fail()
            seen.add(str(guarded))
            roles.add(guard['role'])
            state = guard['state']
            if state == 'absent':
                if guard['role'] in ('worker_config', 'worker_module') or guard['sha256'] is not None:
                    _fail()
                _absent(guarded)
            elif state == 'present':
                if not isinstance(guard['sha256'], str) or not HASH.fullmatch(guard['sha256']):
                    _fail()
                if _guard_hash(guarded, expires, deadline) != guard['sha256']:
                    _fail('approval_attestation_guard_changed')
            else:
                _fail()
            if guard['role'] == 'worker_config': configs.append(guard)
            if guard['role'] == 'worker_module': modules.append(guard)
        if roles != ROLES or not any(Path(g['path']) == _worker_module_path() for g in modules):
            _fail()
        registry_paths = {g['path'] for g in guards if g['role'] == 'native_registry'}
        wal_paths = {g['path'] for g in guards if g['role'] == 'native_registry_wal'}
        if wal_paths != {path + '-wal' for path in registry_paths}:
            _fail()
        if store is not None:
            installation = load_installation_tool(store)
            required_path = str(Path(store.directory) / 'installation-tool.json')
            if (installation is None or len(configs) != 1 or configs[0]['path'] != required_path
                    or configs[0]['sha256'] != installation['sha256']
                    or installation['path'] != required_path
                    or installation['installation_id'] != identity
                    or installation['canonical_tool'] != record['canonical_tool']):
                _fail('approval_attestation_installation_mismatch')
        _time_check(expires, deadline)
        # Do not return evidence if the private attestation changed while guards
        # were being checked. The helper repeats this check immediately before UI.
        if hashlib.sha256(_read_private(path)).hexdigest() != checksum:
            _fail('approval_attestation_changed')
        _time_check(expires, deadline)
        if issued > time.time():
            _fail()
        return {**record, '_sha256': checksum}
    except Fault:
        raise
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        _fail()


def load_attestation(policy, store, *, deadline=None):
    path = getattr(policy, 'native_approval_attestation', None)
    checksum = getattr(policy, 'native_approval_attestation_sha256', None)
    if path is None and checksum is None:
        return None
    if path is None or checksum is None or store is None:
        _fail()
    return validate_attestation(str(path), checksum, store, deadline=deadline)
