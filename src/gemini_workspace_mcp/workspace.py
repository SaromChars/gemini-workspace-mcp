"""Bounded POSIX file operations. No subprocesses and no symlink traversal."""
import difflib
import fnmatch
import hashlib
import os
import secrets
import stat
import threading
from contextlib import contextmanager

from .policy import Fault, integer, text
from . import store as control
from pathlib import Path

MAX_BYTES = 1024 * 1024
MAX_ENTRIES = 10000
MAX_SCAN_BYTES = 8 * MAX_BYTES
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parts(path: str) -> list[str]:
    text(path, 'path', 1024)
    items = path.split('/')
    if any(p in ('', '.', '..') or p.casefold() == '.git' for p in items) or '\\' in path:
        raise Fault('invalid_path', 'use a relative path without dot components, backslashes or .git')
    return items


def regular(info):
    if not stat.S_ISREG(info.st_mode):
        raise Fault('not_regular', 'only regular files are supported')
    if info.st_nlink != 1:
        raise Fault('hardlink_denied', 'files with multiple hard links are not accessible')


class Workspace:
    def __init__(self, store, task_id: str):
        self.store = store
        self.task_id = task_id
        self.lock = threading.RLock()
        self.store.task(task_id)

    @contextmanager
    def root(self, name: str, *, write=False):
        task = self.store.task(self.task_id)
        if write and task['mode'] != 'read_write':
            raise Fault('read_only', 'this task cannot modify workspace files')
        if name not in task['roots']:
            raise Fault('unknown_root', 'root is not registered for this task')
        root = task['roots'][name]
        protected = (*control.protected_paths(), self.store.directory)
        if any(control.overlap(Path(root['path']), path) for path in protected):
            raise Fault('invalid_root', 'workspace overlaps control state, service or Python runtime')
        nofollow_any = getattr(os, 'O_NOFOLLOW_ANY', None)
        if nofollow_any is not None:
            # Darwin can reject symlinks across the entire path without opening
            # ancestors for reading, which connected-folder sandboxes may deny.
            fd = os.open(root['path'], (DIRECTORY_FLAGS & ~os.O_NOFOLLOW) | nofollow_any)
        else:
            fd = os.open('/', DIRECTORY_FLAGS)
        try:
            if nofollow_any is None:
                for part in root['path'].split('/'):
                    if part:
                        next_fd = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
                        os.close(fd)
                        fd = next_fd
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != (root['device'], root['inode']):
                raise Fault('root_changed', 'registered root identity has changed; host must register a new task')
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def parent(self, root_fd, path):
        items = parts(path)
        fd = os.dup(root_fd)
        try:
            for item in items[:-1]:
                next_fd = os.open(item, DIRECTORY_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            yield fd, items[-1]
        finally:
            os.close(fd)

    @staticmethod
    def read_at(parent_fd, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            regular(info)
            if info.st_size > MAX_BYTES:
                raise Fault('file_too_large', 'file exceeds the 1 MiB limit')
            data = stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise Fault('file_too_large', 'file exceeds the 1 MiB limit')
            try:
                decoded = data.decode('utf-8')
            except UnicodeDecodeError as exc:
                raise Fault('not_utf8', 'only UTF-8 text files are supported') from exc
            if '\x00' in decoded:
                raise Fault('not_utf8', 'NUL-containing files are not treated as text')
            return data, decoded, info

    def read(self, root: str, path: str, start_line: int = 1, end_line: int | None = None) -> dict:
        integer(start_line, 'start_line', 1, 2**31 - 1)
        if end_line is not None:
            integer(end_line, 'end_line', start_line, 2**31 - 1)
        with self.root(root) as fd, self.parent(fd, path) as (parent, name):
            data, decoded, _ = self.read_at(parent, name)
        lines = decoded.splitlines(keepends=True)
        stop = min(end_line if end_line is not None else len(lines), start_line + 999)
        selected = ''.join(lines[start_line - 1:stop])
        # Byte-sized file bounds remain authoritative even for a single long line.
        return {'task_id': self.task_id, 'root': root, 'path': path, 'sha256': digest(data),
                'size_bytes': len(data), 'start_line': start_line,
                'end_line': min(stop, len(lines)), 'total_lines': len(lines), 'content': selected,
                'truncated': start_line > 1 or stop < len(lines)}

    def walk(self, fd, stats, prefix='', depth=0):
        if depth > 64:
            stats['truncated'] = True
            return
        with os.scandir(fd) as entries:
            for entry in entries:
                if stats['scanned_entries'] >= MAX_ENTRIES:
                    stats['truncated'] = True
                    return
                stats['scanned_entries'] += 1
                if entry.name.casefold() == '.git':
                    stats['skipped'] += 1
                    continue
                path = prefix + entry.name
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(entry.name, DIRECTORY_FLAGS, dir_fd=fd)
                        try:
                            yield from self.walk(child, stats, path + '/', depth + 1)
                        finally:
                            os.close(child)
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        yield path, info
                    else:
                        stats['skipped'] += 1
                except OSError:
                    stats['skipped'] += 1

    def list(self, root: str, pattern: str = '*', limit: int = 200) -> dict:
        text(pattern, 'pattern', 256)
        integer(limit, 'limit', 1, 500)
        stats = {'scanned_entries': 0, 'skipped': 0, 'truncated': False}
        result = []
        with self.root(root) as fd:
            iterator = self.walk(fd, stats)
            try:
                for path, info in iterator:
                    if fnmatch.fnmatchcase(path, pattern):
                        if len(result) == limit:
                            stats['truncated'] = True
                            break
                        result.append({'path': path, 'size_bytes': info.st_size})
            finally:
                iterator.close()
        return {'root': root, 'files': result, **stats}

    def search(self, root: str, query: str, pattern: str = '*', limit: int = 100) -> dict:
        text(query, 'query', 1024)
        text(pattern, 'pattern', 256)
        integer(limit, 'limit', 1, 200)
        stats = {'scanned_entries': 0, 'scanned_files': 0, 'scanned_bytes': 0, 'skipped': 0, 'truncated': False}
        matches = []
        with self.root(root) as fd:
            iterator = self.walk(fd, stats)
            try:
                for path, _ in iterator:
                    if not fnmatch.fnmatchcase(path, pattern):
                        continue
                    if stats['scanned_files'] >= 1000 or stats['scanned_bytes'] >= MAX_SCAN_BYTES:
                        stats['truncated'] = True
                        break
                    try:
                        with self.parent(fd, path) as (parent, name):
                            data, decoded, _ = self.read_at(parent, name)
                    except (OSError, Fault):
                        stats['skipped'] += 1
                        continue
                    stats['scanned_files'] += 1
                    stats['scanned_bytes'] += len(data)
                    for number, line in enumerate(decoded.splitlines(), 1):
                        if query in line:
                            if len(matches) == limit:
                                stats['truncated'] = True
                                break
                            index = line.index(query)
                            begin = max(0, index - 100)
                            matches.append({'path': path, 'line': number, 'column': index + 1,
                                            'excerpt': line[begin:begin + 500],
                                            'excerpt_truncated': begin > 0 or len(line) > begin + 500})
                    if len(matches) >= limit:
                        stats['truncated'] = True
                        break
            finally:
                iterator.close()
        return {'root': root, 'matches': matches, **stats}

    def preflight_write(self, root: str, path: str, content: str, expected_sha256: str | None = None) -> dict:
        """Check a proposed write without creating or changing workspace files."""
        text(content, 'content', MAX_BYTES, empty=True)
        try:
            data = content.encode('utf-8')
        except UnicodeEncodeError as exc:
            raise Fault('invalid_input', 'content must be valid UTF-8 text') from exc
        if len(data) > MAX_BYTES:
            raise Fault('file_too_large', 'new content exceeds the 1 MiB limit')
        if expected_sha256 is not None:
            import re
            if not isinstance(expected_sha256, str) or not re.fullmatch('[0-9a-f]{64}', expected_sha256):
                raise Fault('invalid_input', 'expected_sha256 must be a lowercase SHA-256 digest')
        with self.root(root, write=True) as fd, self.parent(fd, path) as (parent, name):
            try:
                previous, _, _ = self.read_at(parent, name)
            except FileNotFoundError:
                previous = None
            if previous is None:
                if expected_sha256 is not None:
                    raise Fault('write_conflict', 'target no longer exists')
                operation, current = 'create', None
            else:
                current = digest(previous)
                if expected_sha256 != current:
                    raise Fault('write_conflict', 'existing file requires its current SHA-256; read it again')
                operation = 'update'
            self.store.task(self.task_id)
        return {'operation': operation, 'current_sha256': current}

    def write(self, root: str, path: str, content: str, expected_sha256: str | None = None) -> dict:
        text(content, 'content', MAX_BYTES, empty=True)
        try:
            data = content.encode('utf-8')
        except UnicodeEncodeError as exc:
            raise Fault('invalid_input', 'content must be valid UTF-8 text') from exc
        if len(data) > MAX_BYTES:
            raise Fault('file_too_large', 'new content exceeds the 1 MiB limit')
        if expected_sha256 is not None:
            import re
            if not isinstance(expected_sha256, str) or not re.fullmatch('[0-9a-f]{64}', expected_sha256):
                raise Fault('invalid_input', 'expected_sha256 must be a lowercase SHA-256 digest')
        with self.lock, self.root(root, write=True) as fd, self.parent(fd, path) as (parent, name):
            try:
                previous, old_text, old_info = self.read_at(parent, name)
            except FileNotFoundError:
                previous, old_text, old_info = None, '', None
            if previous is None:
                if expected_sha256 is not None:
                    raise Fault('write_conflict', 'target no longer exists')
            elif expected_sha256 != digest(previous):
                raise Fault('write_conflict', 'existing file requires its current SHA-256; read it again')
            tmp = '.gwmcp-' + secrets.token_hex(16)
            tmp_fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            try:
                with os.fdopen(tmp_fd, 'wb') as stream:
                    stream.write(data)
                    if old_info:
                        os.fchmod(stream.fileno(), stat.S_IMODE(old_info.st_mode) & 0o777)
                    stream.flush()
                    os.fsync(stream.fileno())
                self.store.task(self.task_id)
                if previous is None:
                    # Atomic no-clobber publication; a competing create must fail.
                    try:
                        os.link(tmp, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                    except FileExistsError as exc:
                        raise Fault('write_conflict', 'target was created concurrently') from exc
                else:
                    current, _, current_info = self.read_at(parent, name)
                    if digest(current) != expected_sha256 or (current_info.st_dev, current_info.st_ino) != (old_info.st_dev, old_info.st_ino):
                        raise Fault('write_conflict', 'target changed during update')
                    os.replace(tmp, name, src_dir_fd=parent, dst_dir_fd=parent)
                os.fsync(parent)
            finally:
                try:
                    os.unlink(tmp, dir_fd=parent)
                except FileNotFoundError:
                    pass
        # Bound diff computation itself, not only the serialized output.
        old_preview = old_text[:16000].splitlines(keepends=True)[:1000]
        new_preview = content[:16000].splitlines(keepends=True)[:1000]
        difference = ''.join(difflib.unified_diff(old_preview, new_preview,
                                                 fromfile=path + ':before', tofile=path + ':after'))
        preview_truncated = ''.join(old_preview) != old_text or ''.join(new_preview) != content
        return {'task_id': self.task_id, 'root': root, 'path': path, 'created': previous is None,
                'before_sha256': digest(previous) if previous is not None else None, 'sha256': digest(data),
                'size_bytes': len(data), 'diff': difference[:16000], 'diff_truncated': preview_truncated or len(difference) > 16000}
