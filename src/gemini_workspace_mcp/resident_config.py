"""Load resident mode without touching either endpoint or the host policy."""
import json
import os
import stat
from pathlib import Path

from .policy import Fault


def _fault(code='invalid_daemon_config'):
    raise Fault(code, 'resident configuration or endpoint is invalid or unsafe')


def absolute_path(value, *, socket=False):
    if not isinstance(value, str) or not value.startswith('/') or '\x00' in value:
        _fault()
    try:
        size = len(value.encode('utf-8'))
    except UnicodeError:
        _fault()
    if not size or size > 4096 or (socket and size >= 104):
        _fault()
    if any(component in ('', '.', '..') for component in value.split('/')[1:]):
        _fault()
    return Path(value)


def _open_dir(path):
    """Open the exact directory without traversing a symbolic link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    nofollow_any = getattr(os, 'O_NOFOLLOW_ANY', None)
    if nofollow_any is not None:
        # macOS rejects symlinks in every component without opening ancestor
        # directories for reading, which a connected-folder sandbox can deny.
        return os.open(path, (flags & ~os.O_NOFOLLOW) | nofollow_any)
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def _private_dir(fd):
    st = os.fstat(fd)
    if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        _fault()


def _json(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError()
            result[k] = v
        return result
    def bad(_):
        raise ValueError()
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def load_daemon_config(state_dir):
    """Return fixed string paths, or None when daemon.json is absent."""
    fd = None
    try:
        directory = absolute_path(str(state_dir))
        # Only access CONTROL itself. In particular worker must never inspect
        # the host endpoint, host directory or host policy.
        try:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None  # Preserve standalone startup for a new control directory.
        _private_dir(fd)
        try:
            config = os.open('daemon.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            return None
        with os.fdopen(config, 'rb') as f:
            st = os.fstat(f.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 16384):
                _fault()
            raw = f.read(16385)
        if len(raw) > 16384:
            _fault()
        data = _json(raw.decode('utf-8'))
        if (not isinstance(data, dict) or set(data) != {'version', 'worker_socket', 'host_socket', 'policy_file'}
                or type(data['version']) is not int or data['version'] != 1):
            _fault()
        worker = absolute_path(data['worker_socket'], socket=True)
        host = absolute_path(data['host_socket'], socket=True)
        policy = absolute_path(data['policy_file'])
        if worker == host or worker.parent == host.parent or policy in (worker, host):
            _fault()
        return data
    except Fault:
        raise
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        _fault()
    finally:
        if fd is not None:
            os.close(fd)


def checked_socket_path(path, *, existing):
    """Check only the selected endpoint. Missing is required for new sockets."""
    fd = None
    try:
        if type(existing) is not bool:
            _fault('invalid_socket')
        path = absolute_path(str(path), socket=True)
        fd = _open_dir(path.parent)
        _private_dir(fd)
        try:
            info = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            if existing:
                _fault('invalid_socket')
            return path
        if not existing:
            _fault('invalid_socket')
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            _fault('invalid_socket')
        return path
    except Fault:
        raise
    except (OSError, ValueError, TypeError, UnicodeError):
        _fault('invalid_socket')
    finally:
        if fd is not None:
            os.close(fd)
