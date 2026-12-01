"""Local macOS sandbox regression probes; these are not Gemini model calls."""
import errno
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.workspace import Workspace


@pytest.fixture
def nested_workspace(tmp_path):
    ancestor = tmp_path / 'ancestor'
    root = ancestor / 'work'
    root.mkdir(parents=True)
    (root / 'probe.txt').write_text('native sandbox needle\n', encoding='utf-8')
    store = Store(tmp_path / 'control')
    store.register('sandbox-probe', {'work': str(root)}, 'read_only',
                   (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), 'codex', 'sandbox-origin')
    return store, Workspace(store, 'sandbox-probe'), root, ancestor


@pytest.fixture(params=['native', 'fallback'])
def root_open_mode(request, monkeypatch):
    if request.param == 'native':
        if not hasattr(os, 'O_NOFOLLOW_ANY'):
            pytest.skip('platform does not export O_NOFOLLOW_ANY')
    else:
        monkeypatch.delattr(os, 'O_NOFOLLOW_ANY', raising=False)
    return request.param


@pytest.mark.parametrize('component', ['ancestor', 'leaf'])
def test_registered_root_symlink_components_refused(nested_workspace, root_open_mode, component):
    _, workspace, root, ancestor = nested_workspace
    target = ancestor if component == 'ancestor' else root
    relocated = target.with_name(target.name + '-original')
    target.rename(relocated)
    target.symlink_to(relocated, target_is_directory=True)
    # The underlying root inode is unchanged: rejection must detect the symlink.
    with pytest.raises(OSError) as caught:
        workspace.read('work', 'probe.txt')
    assert caught.value.errno in (errno.ELOOP, errno.ENOTDIR)


def test_registered_root_identity_checked_for_both_open_modes(nested_workspace, root_open_mode):
    _, workspace, root, _ = nested_workspace
    root.rename(root.with_name('old-work'))
    root.mkdir()
    (root / 'probe.txt').write_text('replacement must not be read')
    with pytest.raises(Fault) as caught:
        workspace.read('work', 'probe.txt')
    assert caught.value.code == 'root_changed'


def test_fallback_without_nofollow_any_retains_read_and_search(nested_workspace, monkeypatch):
    _, workspace, _, _ = nested_workspace
    monkeypatch.delattr(os, 'O_NOFOLLOW_ANY', raising=False)
    assert workspace.read('work', 'probe.txt')['content'] == 'native sandbox needle\n'
    assert [item['path'] for item in workspace.list('work')['files']] == ['probe.txt']
    assert [item['path'] for item in workspace.search('work', 'needle')['matches']] == ['probe.txt']


@pytest.mark.skipif(sys.platform != 'darwin' or not hasattr(os, 'O_NOFOLLOW_ANY') or not shutil.which('sandbox-exec'),
                    reason='requires macOS sandbox-exec and O_NOFOLLOW_ANY')
def test_macos_sandbox_denied_ancestor_data_still_allows_registered_root(nested_workspace):
    store, _, root, ancestor = nested_workspace
    # Add a denial only to a generated ancestor. The child retains ordinary
    # interpreter access; no host permissions or Gemini settings are changed.
    profile = '(version 1) (allow default) (deny file-read-data (literal ' + json.dumps(str(ancestor.resolve())) + '))'
    script = r'''
import errno
import json
import os
import sys
from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.workspace import DIRECTORY_FLAGS, Workspace

state, registered_root, denied_ancestor = sys.argv[1:]
workspace = Workspace(Store(state), 'sandbox-probe')
fd = os.open('/', DIRECTORY_FLAGS)
opened_path = ''
old_error = None
try:
    for part in registered_root.split('/'):
        if part:
            opened_path += '/' + part
            next_fd = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
except OSError as exc:
    old_error = {'errno': exc.errno, 'path': opened_path}
finally:
    os.close(fd)
assert old_error is not None, 'sandbox did not reject the old ancestor traversal'
assert old_error['path'] == denied_ancestor, old_error
assert old_error['errno'] in (errno.EPERM, errno.EACCES), old_error
result = {
    'old_traversal_error': old_error,
    'read': workspace.read('work', 'probe.txt'),
    'list': workspace.list('work'),
    'search': workspace.search('work', 'needle'),
}
print(json.dumps(result))
'''
    result = subprocess.run([
        shutil.which('sandbox-exec'), '-p', profile, sys.executable, '-c', script,
        str(store.directory), str(root.resolve()), str(ancestor.resolve()),
    ], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, (
        'sandbox child failed; execute this test outside an already restricted sandbox when '
        'sandbox-exec reports Operation not permitted:\n' + result.stderr)
    observed = json.loads(result.stdout)
    assert observed['old_traversal_error']['path'] == str(ancestor.resolve())
    assert observed['read']['content'] == 'native sandbox needle\n'
    assert [item['path'] for item in observed['list']['files']] == ['probe.txt']
    assert [item['path'] for item in observed['search']['matches']] == ['probe.txt']
