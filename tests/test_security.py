import os
import socket
import stat

import pytest

from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.server import invoke
from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.workspace import MAX_BYTES, Workspace, digest


def error(call, code):
    with pytest.raises(Fault) as caught:
        call()
    assert caught.value.code == code


def test_immutable_registration_and_origin(sandbox):
    store, _, root, config = sandbox
    args = ('task-a', {'work': str(root)}, 'read_write', config['expires_at'], 'codex', 'origin-a')
    assert store.register(*args) == config
    for index, replacement in [(2, 'read_only'), (5, 'other-origin')]:
        altered = list(args)
        altered[index] = replacement
        error(lambda: store.register(*altered), 'task_conflict')
    store.revoke('task-a')
    error(lambda: store.register(*args), 'task_conflict')


@pytest.mark.parametrize('kind', ['same_control', 'parent_of_control', 'inside_control', 'same_roots', 'nested_roots'])
def test_overlapping_roots_rejected(sandbox, kind):
    store, _, root, config = sandbox
    control_child = store.directory / 'child'
    control_child.mkdir()
    child = root / 'child'
    child.mkdir()
    roots = {
        'same_control': {'a': str(store.directory)},
        'parent_of_control': {'a': str(store.directory.parent)},
        'inside_control': {'a': str(control_child)},
        'same_roots': {'a': str(root), 'b': str(root)},
        'nested_roots': {'a': str(root), 'b': str(child)},
    }[kind]
    error(lambda: store.register('other', roots, 'read_only', config['expires_at'], 'codex', 'origin'), 'invalid_root')


def test_owner_only_control_files(sandbox, tmp_path):
    store, _, _, _ = sandbox
    assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    insecure = tmp_path / 'insecure'
    insecure.mkdir(mode=0o755)
    insecure.chmod(0o755)
    error(lambda: Store(insecure), 'invalid_state')
    link = tmp_path / 'linked-control'
    link.symlink_to(store.directory, target_is_directory=True)
    error(lambda: Store(link), 'invalid_state')


@pytest.mark.parametrize('path', ['/etc/passwd', '../outside', 'nested/../../outside', './sample.txt', 'nested//x', 'sample.txt/', '.git/config', '.GIT/config', 'a\\b', 'a\x00b', ''])
def test_invalid_paths_are_refused(sandbox, path):
    _, workspace, root, _ = sandbox
    before = (root / 'sample.txt').read_bytes()
    for operation in (lambda: workspace.read('work', path), lambda: workspace.write('work', path, 'oops')):
        result = invoke(operation)
        assert result.isError
        assert result.structuredContent['error']['code'] in {'invalid_path', 'invalid_input'}
    assert (root / 'sample.txt').read_bytes() == before


@pytest.mark.parametrize('target_kind', ['inside_file', 'outside_file', 'inside_dir', 'outside_dir'])
def test_symlinks_cannot_expand_or_alias_scope(sandbox, tmp_path, target_kind):
    _, workspace, root, _ = sandbox
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'secret.txt').write_text('outside secret')
    inside = root / 'nested'
    inside.mkdir()
    (inside / 'secret.txt').write_text('inside text')
    target = {'inside_file': root / 'sample.txt', 'outside_file': outside / 'secret.txt',
              'inside_dir': inside, 'outside_dir': outside}[target_kind]
    (root / 'link').symlink_to(target, target_is_directory=target.is_dir())
    path = 'link/secret.txt' if target.is_dir() else 'link'
    for operation in (lambda: workspace.read('work', path), lambda: workspace.write('work', path, 'changed')):
        result = invoke(operation)
        assert result.isError
        assert result.structuredContent['error']['code'] == 'unsafe_path'
    assert (outside / 'secret.txt').read_text() == 'outside secret'
    assert not any(item['path'].startswith('link') for item in workspace.list('work')['files'])


def test_hardlinks_are_refused_for_read_write_and_search(sandbox, tmp_path):
    _, workspace, root, _ = sandbox
    target = tmp_path / 'outside.txt'
    target.write_text('private needle')
    os.link(target, root / 'hardlink.txt')
    for operation in (lambda: workspace.read('work', 'hardlink.txt'), lambda: workspace.write('work', 'hardlink.txt', 'changed')):
        error(operation, 'hardlink_denied')
    assert 'hardlink.txt' not in {item['path'] for item in workspace.list('work')['files']}
    assert 'hardlink.txt' not in {item['path'] for item in workspace.search('work', 'needle')['matches']}
    assert target.read_text() == 'private needle'


@pytest.mark.parametrize('special', ['fifo', 'socket', 'directory'])
def test_special_files_are_refused_without_blocking(sandbox, special, monkeypatch):
    _, workspace, root, _ = sandbox
    target = root / 'special'
    sock = None
    try:
        if special == 'fifo':
            os.mkfifo(target)
        elif special == 'socket':
            sock = socket.socket(socket.AF_UNIX)
            monkeypatch.chdir(root)
            sock.bind('special')
        else:
            target.mkdir()
        for operation in (lambda: workspace.read('work', 'special'), lambda: workspace.write('work', 'special', 'x')):
            result = invoke(operation)
            assert result.isError
            assert result.structuredContent['error']['code'] in {'not_regular', 'io_error'}
    finally:
        if sock:
            sock.close()


def test_root_replacement_rejected_even_after_restart(sandbox):
    store, workspace, root, _ = sandbox
    moved = root.with_name('original-root')
    root.rename(moved)
    root.mkdir()
    (root / 'sample.txt').write_text('replacement')
    for current in (workspace, Workspace(Store(store.directory), 'task-a')):
        for operation in (lambda: current.read('work', 'sample.txt'), lambda: current.write('work', 'new.txt', 'oops')):
            error(operation, 'root_changed')
    assert not (root / 'new.txt').exists()


def test_unknown_root_is_not_a_path(sandbox):
    _, workspace, _, _ = sandbox
    error(lambda: workspace.read('/etc', 'passwd'), 'unknown_root')


def test_read_ranges_digest_and_bounded_lines(sandbox):
    _, workspace, root, _ = sandbox
    response = workspace.read('work', 'sample.txt', 2, 2)
    assert response['content'] == 'needle 中文\n'
    assert response['sha256'] == digest((root / 'sample.txt').read_bytes())
    assert response['truncated'] and response['total_lines'] == 3
    (root / 'many.txt').write_text('line\n' * 1100)
    response = workspace.read('work', 'many.txt')
    assert response['end_line'] == 1000 and response['truncated']
    assert len(response['content'].splitlines()) == 1000


@pytest.mark.parametrize('payload,code', [(b'\xff', 'not_utf8'), (b'a\x00b', 'not_utf8'), (b'x' * (MAX_BYTES + 1), 'file_too_large')])
def test_non_text_and_large_files_refused(sandbox, payload, code):
    _, workspace, root, _ = sandbox
    (root / 'input.bin').write_bytes(payload)
    error(lambda: workspace.read('work', 'input.bin'), code)


def test_write_requires_fresh_digest_and_preserves_file_on_conflict(sandbox):
    _, workspace, root, _ = sandbox
    initial = workspace.read('work', 'sample.txt')
    error(lambda: workspace.write('work', 'sample.txt', 'changed'), 'write_conflict')
    (root / 'sample.txt').write_text('external change')
    error(lambda: workspace.write('work', 'sample.txt', 'overwrite', initial['sha256']), 'write_conflict')
    assert (root / 'sample.txt').read_text() == 'external change'
    current = workspace.read('work', 'sample.txt')
    updated = workspace.write('work', 'sample.txt', 'authorized\n', current['sha256'])
    assert updated['before_sha256'] == current['sha256'] and not updated['created']
    assert workspace.read('work', 'sample.txt')['sha256'] == updated['sha256']
    created = workspace.write('work', 'new.txt', 'new\n')
    assert created['created'] and created['before_sha256'] is None
    error(lambda: workspace.write('work', 'missing.txt', 'new', created['sha256']), 'write_conflict')
    assert not list(root.glob('.gwmcp-*'))


def test_search_and_listing_truncation_and_exclusions(sandbox):
    _, workspace, root, _ = sandbox
    protected = root / '.git'
    protected.mkdir()
    (protected / 'secret').write_text('needle')
    for number in range(4):
        (root / f'file{number}.txt').write_text('needle\n' * 4)
    listing = workspace.list('work', '*.txt', limit=2)
    assert len(listing['files']) == 2 and listing['truncated']
    matches = workspace.search('work', 'needle', limit=2)
    assert len(matches['matches']) == 2 and matches['truncated']
    assert not any('.git' in item['path'] for item in workspace.list('work')['files'])
    assert workspace.search('work', 'no match')['matches'] == []


def test_no_clobber_create_race_and_temporary_cleanup(sandbox, monkeypatch):
    _, workspace, root, _ = sandbox
    original_link = os.link
    def racing_link(source, target, **kwargs):
        (root / target).write_text('competing writer')
        return original_link(source, target, **kwargs)
    monkeypatch.setattr(os, 'link', racing_link)
    error(lambda: workspace.write('work', 'race.txt', 'our content'), 'write_conflict')
    assert (root / 'race.txt').read_text() == 'competing writer'
    assert not list(root.glob('.gwmcp-*'))


def test_revoke_before_publication_aborts_without_workspace_change(sandbox, monkeypatch):
    store, workspace, root, _ = sandbox
    original_task = store.task
    calls = 0
    def revoke_on_recheck(task_id, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            with store.connect() as db:
                db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
        return original_task(task_id, **kwargs)
    monkeypatch.setattr(store, 'task', revoke_on_recheck)
    error(lambda: workspace.write('work', 'not-published.txt', 'payload'), 'revoked')
    assert not (root / 'not-published.txt').exists()
    assert not list(root.glob('.gwmcp-*'))


def test_invalid_unicode_write_is_stable_error(sandbox):
    _, workspace, root, _ = sandbox
    result = invoke(workspace.write, 'work', 'bad.txt', '\ud800')
    assert result.isError
    assert result.structuredContent['error']['code'] == 'invalid_input'
    assert not (root / 'bad.txt').exists()


def test_large_diff_is_bounded_and_marked(sandbox):
    _, workspace, root, _ = sandbox
    (root / 'large.txt').write_text('old\n' * 20000)
    current = workspace.read('work', 'large.txt')
    updated = workspace.write('work', 'large.txt', 'new\n' * 20000, current['sha256'])
    assert updated['diff_truncated'] and len(updated['diff']) <= 16000
    assert (root / 'large.txt').read_text() == 'new\n' * 20000


@pytest.mark.parametrize('protected_kind', ['service', 'venv', 'base_python'])
def test_runtime_roots_rejected(sandbox, protected_kind):
    import sys
    from pathlib import Path
    from gemini_workspace_mcp import store as control
    store, _, _, config = sandbox
    protected = {'service': Path(control.__file__).resolve().parent,
                 'venv': Path(sys.prefix).resolve(),
                 'base_python': Path(sys.base_prefix).resolve()}[protected_kind]
    # Registration reads metadata only; no file tool is invoked on these real paths.
    error(lambda: store.register('runtime-probe', {'runtime': str(protected)}, 'read_only',
                                 config['expires_at'], 'codex', 'runtime-origin'), 'invalid_root')
    error(lambda: store.task('runtime-probe'), 'unknown_task')


def test_existing_registration_rechecks_runtime_protection(sandbox, monkeypatch):
    store, workspace, root, _ = sandbox
    before = (root / 'sample.txt').read_bytes()
    assert workspace.read('work', 'sample.txt')['content']
    monkeypatch.setattr('gemini_workspace_mcp.store.protected_paths', lambda: (root.resolve(),))
    for current in (workspace, Workspace(Store(store.directory), 'task-a')):
        for operation in (lambda: current.read('work', 'sample.txt'),
                          lambda: current.write('work', 'forbidden.txt', 'must not publish'),
                          lambda: current.list('work'),
                          lambda: current.search('work', 'needle')):
            error(operation, 'invalid_root')
    assert (root / 'sample.txt').read_bytes() == before
    assert not (root / 'forbidden.txt').exists()


def test_relocated_control_database_inside_existing_root_is_rejected(sandbox):
    import shutil
    store, _, root, _ = sandbox
    relocated = root / 'moved-control'
    relocated.mkdir(mode=0o700)
    shutil.copy2(store.path, relocated / 'control.sqlite3')
    reopened = Store(relocated)
    workspace = Workspace(reopened, 'task-a')
    error(lambda: workspace.read('work', 'sample.txt'), 'invalid_root')
    error(lambda: workspace.write('work', 'forbidden.txt', 'must not publish'), 'invalid_root')
    assert not (root / 'forbidden.txt').exists()
