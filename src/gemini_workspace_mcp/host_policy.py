"""Immutable host policy and per-request workspace bounds."""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from .capabilities import reject_secret
from .policy import Fault, identifier, text
from .store import overlap, protected_paths


ALLOWED_MODELS = ('Hydrogen', 'Neon', 'Carbon')


def _error():
    raise Fault('invalid_policy', 'invalid or unsafe host policy')


def _private_file(path):
    raw = Path(path)
    if not raw.is_absolute() or raw.is_symlink() or raw.parent.is_symlink():
        _error()
    fd = os.open(raw, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 131072:
            _error()
        data = f.read(131073)
        if len(data) > 131072:
            _error()
    return data


def _directory(value):
    raw = Path(value)
    if not raw.is_absolute() or raw.is_symlink():
        _error()
    result = raw.resolve(strict=True)
    st = result.stat()
    if not stat.S_ISDIR(st.st_mode):
        _error()
    return result, (st.st_dev, st.st_ino)


def helper_digest(path):
    path = Path(path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        if parent.st_uid not in (0, os.getuid()) or stat.S_IMODE(parent.st_mode) & 0o022:
            _error()
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'rb') as f:
            st = os.fstat(f.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not st.st_mode & 0o111
                    or st.st_uid not in (0, os.getuid()) or stat.S_IMODE(st.st_mode) & 0o022):
                _error()
            magic = f.read(4)
            if magic not in (b'\x7fELF', b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce', b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca'):
                _error()
            h = hashlib.sha256(magic)
            while data := f.read(65536):
                h.update(data)
        return h.hexdigest()
    finally:
        os.close(directory)


class HostPolicy:
    @classmethod
    def load(cls, path, store):
        try:
            raw = Path(path)
            data = json.loads(_private_file(raw))
            if not isinstance(data, dict):
                _error()
            required = {'version', 'allowed_roots', 'max_ttl_seconds', 'max_queue', 'requests_per_minute', 'helper_path', 'helper_sha256', 'helper_timeout_seconds', 'private_dir', 'model'}
            optional = {
                'origin_host', 'allow_native_write_approval', 'native_server_name',
                'native_approval_attestation', 'native_approval_attestation_sha256',
                'max_concurrent_tasks', 'idle_guard_seconds', 'auto_activate_app',
                'restore_previous_app', 'enable_background_dispatcher',
                'allowed_models', 'default_model',
            }
            if not required <= data.keys() or data.keys() - required - optional or data['version'] != 1 or type(data['version']) is not int:
                _error()
            for name, lo, hi in [('max_ttl_seconds', 1, 86400), ('max_queue', 1, 10000), ('requests_per_minute', 1, 10000), ('helper_timeout_seconds', 2, 45)]:
                if type(data[name]) is not int or not lo <= data[name] <= hi:
                    _error()
            max_concurrent = data.get('max_concurrent_tasks', 3)
            if type(max_concurrent) is not int or not 1 <= max_concurrent <= 16:
                _error()
            idle_guard_seconds = data.get('idle_guard_seconds', 5.0)
            if type(idle_guard_seconds) not in (int, float) or isinstance(idle_guard_seconds, bool) or not 0.0 <= float(idle_guard_seconds) <= 300.0:
                _error()
            idle_guard_seconds = float(idle_guard_seconds)
            for bname, default_val in [('auto_activate_app', True), ('restore_previous_app', True), ('enable_background_dispatcher', True)]:
                if type(data.get(bname, default_val)) is not bool:
                    _error()
            if not isinstance(data['model'], str) or data['model'] not in ALLOWED_MODELS:
                _error()
            configured = data.get('allowed_models')
            if configured is None:
                allowed_models = [data['model']]
            else:
                if (not isinstance(configured, list) or not configured
                        or any(not isinstance(name, str) or name not in ALLOWED_MODELS for name in configured)
                        or len(set(configured)) != len(configured)):
                    _error()
                allowed_models = list(configured)
            default_model = data.get('default_model')
            if default_model is None:
                if data['model'] not in allowed_models:
                    _error()
                default_model = data['model']
            elif not isinstance(default_model, str) or default_model not in allowed_models:
                _error()
            identifier(data.get('origin_host', 'codex'), 'origin_host')
            if type(data.get('allow_native_write_approval', False)) is not bool:
                _error()
            reject_secret(data.get('native_server_name', 'gemini-workspace'))
            identifier(data.get('native_server_name', 'gemini-workspace'), 'native_server_name')
            private, _ = _directory(data['private_dir'])
            st = private.stat()
            if (st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700
                    or any(overlap(private, p) for p in (store.directory, *protected_paths()))):
                _error()
            attestation = data.get('native_approval_attestation')
            attestation_hash = data.get('native_approval_attestation_sha256')
            if ('native_approval_attestation' in data) != ('native_approval_attestation_sha256' in data):
                _error()
            if attestation is not None or attestation_hash is not None:
                if (not isinstance(attestation, str) or not attestation.startswith('/') or '\x00' in attestation
                        or any(part in ('', '.', '..') for part in attestation.split('/')[1:])
                        or not isinstance(attestation_hash, str) or not re.fullmatch('[0-9a-f]{64}', attestation_hash)):
                    _error()
                reject_secret(attestation)
                attestation = Path(attestation)
                if (attestation.is_symlink() or attestation.parent.is_symlink()
                        or (attestation.parent != private and private not in attestation.parent.parents)):
                    _error()
            elif 'native_approval_attestation' in data:
                # Optional means omitted; an explicit pair must be usable paths/hash.
                _error()
            helper = Path(data['helper_path'])
            if not helper.is_absolute() or helper.is_symlink() or helper.parent.is_symlink():
                _error()
            helper = helper.resolve(strict=True)
            checksum = data['helper_sha256']
            if not isinstance(checksum, str) or not re.fullmatch('[0-9a-f]{64}', checksum) or helper_digest(helper) != checksum:
                _error()
            if not isinstance(data['allowed_roots'], dict) or not data['allowed_roots'] or len(data['allowed_roots']) > 64:
                _error()
            protected = (raw.resolve(strict=True).parent, helper.parent, private, store.directory, *protected_paths())
            roots = {}
            for name, spec in data['allowed_roots'].items():
                identifier(name, 'root name')
                if not isinstance(spec, dict) or set(spec) != {'path', 'mode'} or spec['mode'] not in ('read_only', 'read_write'):
                    _error()
                root, identity = _directory(spec['path'])
                if any(overlap(root, p) for p in protected):
                    _error()
                roots[name] = {'path': str(root), 'mode': spec['mode'], 'device': identity[0], 'inode': identity[1]}
            obj = cls()
            for key in required | {'origin_host'}:
                if key not in ('allowed_roots', 'helper_path', 'private_dir'):
                    setattr(obj, key, data.get(key, 'codex'))
            obj.allowed_roots, obj.helper_path, obj.private_dir = roots, helper, private
            obj.allowed_models, obj.default_model = tuple(allowed_models), default_model
            obj.model = default_model
            obj.max_concurrent_tasks = max_concurrent
            obj.idle_guard_seconds = idle_guard_seconds
            obj.auto_activate_app = data.get('auto_activate_app', True)
            obj.restore_previous_app = data.get('restore_previous_app', True)
            obj.enable_background_dispatcher = data.get('enable_background_dispatcher', True)
            obj.allow_native_write_approval = data.get('allow_native_write_approval', False)
            obj.native_server_name = data.get('native_server_name', 'gemini-workspace')
            obj.native_approval_attestation = attestation
            obj.native_approval_attestation_sha256 = attestation_hash
            obj.control_dir = store.directory
            obj._protected = protected
            return obj
        except (OSError, ValueError, TypeError, KeyError):
            _error()

    def validate_request(self, roots, mode, ttl_seconds, origin_id):
        reject_secret([roots, mode, origin_id])
        if mode not in ('read_only', 'read_write') or type(ttl_seconds) is not int or not 1 <= ttl_seconds <= self.max_ttl_seconds:
            raise Fault('policy_denied', 'mode or TTL exceeds host policy')
        text(origin_id, 'origin_id', 512)
        if not isinstance(roots, dict) or not 1 <= len(roots) <= 8:
            raise Fault('policy_denied', 'request must contain 1..8 named roots')
        normalized = {}
        for name, value in roots.items():
            identifier(name, 'root name')
            try:
                root, _ = _directory(value)
                candidates = []
                for allowed in self.allowed_roots.values():
                    base, identity = _directory(allowed['path'])
                    if identity != (allowed['device'], allowed['inode']):
                        raise Fault('policy_denied', 'allowed root identity changed')
                    if (root == base or base in root.parents) and (mode == 'read_only' or allowed['mode'] == 'read_write'):
                        candidates.append(base)
                if not candidates or any(overlap(root, p) for p in self._protected):
                    raise Fault('policy_denied', 'workspace exceeds host policy')
            except (OSError, TypeError, ValueError):
                raise Fault('policy_denied', 'workspace is unavailable') from None
            if any(overlap(root, Path(p)) for p in normalized.values()):
                raise Fault('policy_denied', 'workspace roots must not overlap')
            normalized[name] = str(root)
        return normalized
