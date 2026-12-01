import hashlib
import json
import os
import shutil
from datetime import datetime, timedelta, timezone

import pytest

from gemini_workspace_mcp.host_policy import HostPolicy
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store


@pytest.fixture
def setup_policy(tmp_path):
    work = tmp_path / 'work'; work.mkdir()
    child = work / 'child'; child.mkdir()
    private = tmp_path / 'private'; private.mkdir(mode=0o700)
    policy_dir = tmp_path / 'policy'; policy_dir.mkdir()
    helper_dir = tmp_path / 'helper'; helper_dir.mkdir()
    helper = helper_dir / 'helper'; shutil.copyfile('/bin/ls', helper); helper.chmod(0o700)
    store = Store(tmp_path / 'control')
    data = dict(version=1, allowed_roots={'work': {'path': str(work), 'mode': 'read_only'}},
                max_ttl_seconds=3600, max_queue=2, requests_per_minute=3, helper_path=str(helper),
                helper_sha256=hashlib.sha256(helper.read_bytes()).hexdigest(), helper_timeout_seconds=2,
                private_dir=str(private), model='Neon')
    file = policy_dir / 'policy.json'; file.write_text(json.dumps(data)); file.chmod(0o600)
    return store, data, file, work, child


def test_request_bounds_and_mode(setup_policy):
    store, data, file, work, child = setup_policy
    policy = HostPolicy.load(file, store)
    assert policy.validate_request({'sub': str(child)}, 'read_only', 30, 'origin') == {'sub': str(child.resolve())}
    for roots, mode, ttl in [({'x': str(child)}, 'read_write', 30), ({'x': str(child.parent.parent)}, 'read_only', 30),
                             ({'x': str(child)}, 'read_only', 3601), ({'x': str(child), 'y': str(work)}, 'read_only', 30)]:
        with pytest.raises(Fault):
            policy.validate_request(roots, mode, ttl, 'origin')


def test_policy_permissions_digest_and_identity(setup_policy):
    store, data, file, work, child = setup_policy
    policy = HostPolicy.load(file, store)
    os.rename(work, work.with_name('old-work')); work.mkdir()
    with pytest.raises(Fault):
        policy.validate_request({'x': str(work)}, 'read_only', 10, 'origin')
    file.chmod(0o644)
    with pytest.raises(Fault): HostPolicy.load(file, store)
    file.chmod(0o600)
    data['helper_sha256'] = '0' * 64; file.write_text(json.dumps(data))
    with pytest.raises(Fault): HostPolicy.load(file, store)


def test_private_and_helper_directories_cannot_be_work_roots(setup_policy):
    store, data, file, _, _ = setup_policy
    for path in [data['private_dir'], str(file.parent), str(store.directory), str(__import__('pathlib').Path(data['helper_path']).parent)]:
        data['allowed_roots'] = {'bad': {'path': path, 'mode': 'read_only'}}
        file.write_text(json.dumps(data))
        with pytest.raises(Fault): HostPolicy.load(file, store)


def test_reject_dynamic_helper_script_even_when_digest_matches(setup_policy):
    store, data, file, _, _ = setup_policy
    helper = __import__('pathlib').Path(data['helper_path'])
    helper.write_text('#!/bin/sh\nexit 0\n')
    data['helper_sha256'] = hashlib.sha256(helper.read_bytes()).hexdigest()
    file.write_text(json.dumps(data))
    with pytest.raises(Fault): HostPolicy.load(file, store)


def test_private_dir_cannot_overlap_control_or_runtime(setup_policy, monkeypatch):
    store, data, file, _, _ = setup_policy
    private = data['private_dir']
    data['private_dir'] = str(store.directory)
    file.write_text(json.dumps(data))
    with pytest.raises(Fault): HostPolicy.load(file, store)
    data['private_dir'] = private
    file.write_text(json.dumps(data))
    monkeypatch.setattr('gemini_workspace_mcp.host_policy.protected_paths', lambda: (__import__('pathlib').Path(private),))
    with pytest.raises(Fault): HostPolicy.load(file, store)


@pytest.mark.parametrize('target', ['binary', 'parent'])
@pytest.mark.parametrize('mode', [0o702, 0o720])
def test_helper_group_world_writable_rejected_at_load_and_recheck(setup_policy, target, mode):
    from gemini_workspace_mcp.host_policy import helper_digest
    store, data, file, _, _ = setup_policy
    helper = __import__('pathlib').Path(data['helper_path'])
    HostPolicy.load(file, store)
    (helper if target == 'binary' else helper.parent).chmod(mode)
    with pytest.raises(Fault): helper_digest(helper)
    with pytest.raises(Fault): HostPolicy.load(file, store)


def test_helper_rejects_foreign_owner_on_recheck(setup_policy, monkeypatch):
    from gemini_workspace_mcp.host_policy import helper_digest
    _, data, _, _, _ = setup_policy
    helper = __import__('pathlib').Path(data['helper_path'])
    owner = helper.stat().st_uid
    if owner == 0:
        pytest.skip('root-owned binary is explicitly trusted')
    monkeypatch.setattr('gemini_workspace_mcp.host_policy.os.getuid', lambda: owner + 10000)
    with pytest.raises(Fault): helper_digest(helper)


def test_native_approval_policy_defaults_and_strict_types(setup_policy):
    store, data, file, _, _ = setup_policy
    loaded = HostPolicy.load(file, store)
    assert loaded.allow_native_write_approval is False
    assert loaded.native_server_name == 'gemini-workspace'
    data['allow_native_write_approval'] = True
    data['native_server_name'] = 'other-server'
    file.write_text(json.dumps(data))
    loaded = HostPolicy.load(file, store)
    assert loaded.allow_native_write_approval is True and loaded.native_server_name == 'other-server'
    for key, value in [('allow_native_write_approval', 1), ('allow_native_write_approval', 'true'),
                       ('native_server_name', ''), ('native_server_name', 'bad name')]:
        candidate = {**data, key: value}
        file.write_text(json.dumps(candidate))
        with pytest.raises(Fault): HostPolicy.load(file, store)


def test_legacy_single_model_policy_exposes_defaults(setup_policy):
    store, data, file, _, _ = setup_policy
    for name in ('Hydrogen', 'Neon', 'Carbon'):
        file.write_text(json.dumps({**data, 'model': name}))
        policy = HostPolicy.load(file, store)
        assert policy.allowed_models == (name,) and policy.default_model == name and policy.model == name


def test_explicit_allowed_models_and_default_model(setup_policy):
    store, data, file, _, _ = setup_policy
    file.write_text(json.dumps({**data, 'model': 'Neon', 'allowed_models': ['Hydrogen', 'Neon'],
                                'default_model': 'Hydrogen'}))
    policy = HostPolicy.load(file, store)
    assert policy.allowed_models == ('Hydrogen', 'Neon')
    assert policy.default_model == 'Hydrogen' and policy.model == 'Hydrogen'


def test_allowed_models_without_default_falls_back_to_legacy_model(setup_policy):
    store, data, file, _, _ = setup_policy
    file.write_text(json.dumps({**data, 'model': 'Carbon', 'allowed_models': ['Carbon', 'Neon']}))
    policy = HostPolicy.load(file, store)
    assert policy.allowed_models == ('Carbon', 'Neon') and policy.default_model == 'Carbon'


@pytest.mark.parametrize('changes', [
    {'model': 'Gemini'},
    {'model': 5},
    {'model': ['Neon']},
    {'allowed_models': []},
    {'allowed_models': ['Neon', 'Neon']},
    {'allowed_models': ['Neon', 'Gemini']},
    {'allowed_models': ['Neon', 5]},
    {'allowed_models': 'Neon'},
    {'allowed_models': ['Hydrogen', 'Neon'], 'default_model': 'Carbon'},
    {'allowed_models': ['Hydrogen', 'Neon'], 'default_model': 2},
    {'allowed_models': ['Hydrogen', 'Carbon']},
    {'default_model': 'Hydrogen'},
])
def test_invalid_model_policy_fails_closed(setup_policy, changes):
    store, data, file, _, _ = setup_policy
    file.write_text(json.dumps({**data, **changes}))
    with pytest.raises(Fault) as caught:
        HostPolicy.load(file, store)
    assert caught.value.code == 'invalid_policy'
