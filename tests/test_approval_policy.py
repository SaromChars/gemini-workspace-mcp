import hashlib
import os
from types import SimpleNamespace

import pytest

from gemini_workspace_mcp.approval_policy import validate_rules
from gemini_workspace_mcp.policy import Fault


ROOTS = {'work': '/not-used-in-rule-validation'}
CREATE = {'root': 'work', 'path': 'dir/result.json', 'operation': 'create', 'expected_sha256': None}


def test_rules_default_closed_and_exact():
    policy = SimpleNamespace(allow_native_write_approval=True)
    assert validate_rules(policy, ROOTS, 'read_write') == []
    assert validate_rules(policy, ROOTS, 'read_write', [CREATE]) == [CREATE]
    for disabled, mode in [(False, 'read_write'), (True, 'read_only')]:
        with pytest.raises(Fault):
            validate_rules(SimpleNamespace(allow_native_write_approval=disabled), ROOTS, mode, [CREATE])
    valid_update = {**CREATE, 'operation': 'update', 'expected_sha256': 'a' * 64}
    assert validate_rules(policy, ROOTS, 'read_write', [valid_update]) == [valid_update]
    assert validate_rules(SimpleNamespace(), ROOTS, 'read_only', []) == []


@pytest.mark.parametrize('rules', [
    None, {}, [CREATE] * 17, [CREATE, CREATE], [{**CREATE, 'extra': 1}],
    [{k: v for k, v in CREATE.items() if k != 'expected_sha256'}],
    [{**CREATE, 'root': 'other'}], [{**CREATE, 'path': '../escape'}],
    [{**CREATE, 'path': '/absolute'}], [{**CREATE, 'path': '.git/config'}],
    [{**CREATE, 'path': 'a//b'}], [{**CREATE, 'operation': 'create', 'expected_sha256': 'a' * 64}],
    [{**CREATE, 'operation': 'update', 'expected_sha256': None}],
    [{**CREATE, 'operation': 'update', 'expected_sha256': 'A' * 64}],
    [{**CREATE, 'operation': 'delete'}],
])
def test_rules_reject_ambiguous_or_out_of_scope(rules):
    with pytest.raises(Fault):
        validate_rules(SimpleNamespace(allow_native_write_approval=True), ROOTS, 'read_write', rules)


def test_preflight_create_update_never_mutates(sandbox):
    store, workspace, root, _ = sandbox
    before = {p.name: (p.stat().st_ino, p.stat().st_mode, p.read_bytes()) for p in root.iterdir()}
    assert workspace.preflight_write('work', 'new.txt', 'new') == {'operation': 'create', 'current_sha256': None}
    digest = hashlib.sha256((root / 'sample.txt').read_bytes()).hexdigest()
    assert workspace.preflight_write('work', 'sample.txt', 'replacement', digest) == {'operation': 'update', 'current_sha256': digest}
    assert {p.name: (p.stat().st_ino, p.stat().st_mode, p.read_bytes()) for p in root.iterdir()} == before


@pytest.mark.parametrize('content', ['x\x00y', '\ud800', 'a' * (1024 * 1024 + 1)])
def test_preflight_rejects_invalid_content_without_changes(sandbox, content):
    _, workspace, root, _ = sandbox
    with pytest.raises(Fault): workspace.preflight_write('work', 'new.txt', content)
    assert not (root / 'new.txt').exists()


def test_preflight_rejects_conflicts_and_unsafe_targets(sandbox):
    _, workspace, root, _ = sandbox
    (root / 'link').symlink_to('sample.txt')
    os.link(root / 'sample.txt', root / 'hardlink')
    os.mkfifo(root / 'fifo')
    for path, expected in [('sample.txt', None), ('new.txt', '0' * 64), ('link', None), ('hardlink', None), ('fifo', None), ('../outside', None)]:
        with pytest.raises((Fault, OSError)):
            workspace.preflight_write('work', path, 'x', expected)
    assert not (root / 'new.txt').exists()


def test_preflight_rechecks_revocation_before_return(sandbox, monkeypatch):
    store, workspace, root, _ = sandbox
    original = store.task
    calls = 0
    def revoked(task_id, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            store.revoke(task_id)
        return original(task_id, **kwargs)
    monkeypatch.setattr(store, 'task', revoked)
    with pytest.raises(Fault): workspace.preflight_write('work', 'new.txt', 'x')
    assert not (root / 'new.txt').exists()


def test_preflight_read_only_and_changed_root(sandbox):
    store, workspace, root, config = sandbox
    with store.connect() as db:
        import json
        config['mode'] = 'read_only'
        db.execute('UPDATE tasks SET config=? WHERE task_id=?', (json.dumps(config), 'task-a'))
    with pytest.raises(Fault): workspace.preflight_write('work', 'new.txt', 'x')
    with store.connect() as db:
        config['mode'] = 'read_write'
        db.execute('UPDATE tasks SET config=? WHERE task_id=?', (json.dumps(config), 'task-a'))
    root.rename(root.with_name('old-root'))
    root.mkdir()
    with pytest.raises(Fault): workspace.preflight_write('work', 'new.txt', 'x')
    assert not (root / 'new.txt').exists()
