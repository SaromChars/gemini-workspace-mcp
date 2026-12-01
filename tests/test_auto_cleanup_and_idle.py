"""Tests for idle guard, auto-activate/restore policy, Task ID title prompt, and UI flags."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from gemini_workspace_mcp.host_control import HostController
from gemini_workspace_mcp.host_policy import HostPolicy
from gemini_workspace_mcp.native_helper import NativeHelper
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store

from .test_host_control import FakeHelper, FakePolicy, create
from .test_multi_session_concurrency import _write_policy_file


def test_policy_idle_and_activate_defaults_and_validation(tmp_path):
    pol_path, store = _write_policy_file(tmp_path)
    loaded = HostPolicy.load(pol_path, store)
    assert loaded.idle_guard_seconds == 5.0
    assert loaded.auto_activate_app is True
    assert loaded.restore_previous_app is True

    custom_dir = tmp_path / 'custom'
    custom_dir.mkdir()
    pol_custom, store2 = _write_policy_file(
        custom_dir,
        extra={
            'idle_guard_seconds': 12.5,
            'auto_activate_app': False,
            'restore_previous_app': False,
        },
    )
    loaded2 = HostPolicy.load(pol_custom, store2)
    assert loaded2.idle_guard_seconds == 12.5
    assert loaded2.auto_activate_app is False
    assert loaded2.restore_previous_app is False

    for bad in (-1, 301, True, '5'):
        bdir = tmp_path / f'bad_{type(bad).__name__}_{bad}'
        bdir.mkdir()
        pol_bad, store_bad = _write_policy_file(bdir, extra={'idle_guard_seconds': bad})
        with pytest.raises(Fault):
            HostPolicy.load(pol_bad, store_bad)

    bb_dir = tmp_path / 'bad_bool'
    bb_dir.mkdir()
    pol_bad_bool, store_bb = _write_policy_file(bb_dir, extra={'auto_activate_app': 'yes'})
    with pytest.raises(Fault):
        HostPolicy.load(pol_bad_bool, store_bb)


def test_prompt_has_task_id_title_and_task_stage_file(tmp_path):
    store = Store(tmp_path / 'control')
    policy = FakePolicy(tmp_path)
    helper = FakeHelper()
    controller = HostController(store, policy, helper)
    created = create((controller, store, policy, helper), 'prompt-tag-1')
    tid = created['task_id']
    with store.connect() as db:
        row = db.execute('SELECT paths FROM host_jobs WHERE task_id=?', (tid,)).fetchone()
    text = Path(json.loads(row['paths'])['prompt']).read_text(encoding='utf-8')
    short_tag = tid[5:13]
    assert text.startswith(f'Task ID: {short_tag}. This task ID is very important and must be set as the conversation title.')
    assert 'Do not mention or apologize for conversation titles in your reply' in text
    assert 'task_stage_file(task_id, capability, root, path, content, expected_sha256=null)' in text


async def test_native_helper_passes_ui_flags(tmp_path):
    priv = tmp_path / 'priv'
    priv.mkdir(mode=0o700)
    prompt = priv / 'prompt.txt'
    prompt.write_text('hello', encoding='utf-8')
    prompt.chmod(0o600)
    receipt = priv / 'receipt.json'
    receipt_data = {
        'ok': True, 'state': 'prepared', 'submitted': False, 'mode': 'Task',
        'model': 'Neon', 'conversation_context': 'fresh_task_no_chips_observed',
        'receipt_id': '11111111-1111-4111-8111-111111111111',
        'prompt_sha256': hashlib.sha256(b'hello').hexdigest(),
        'prompt_length': 5, 'pid': 123,
    }
    receipt.write_text(json.dumps(receipt_data), encoding='utf-8')
    receipt.chmod(0o600)

    policy = SimpleNamespace(
        private_dir=str(priv),
        helper_path='/bin/echo',
        helper_sha256='0' * 64,
        helper_timeout_seconds=10,
        default_model='Neon',
        max_concurrent_tasks=3,
        idle_guard_seconds=5.0,
        auto_activate_app=True,
        restore_previous_app=True,
    )
    helper = NativeHelper(policy)
    helper._check_helper = lambda: True
    calls = []

    async def fake_invoke(*args):
        calls.append(args)
        if args[0] == 'new':
            return {'ok': True, 'state': 'new_draft_observed', 'mode': 'Task'}, None
        if args[0] == 'prepare':
            return {'ok': True, 'state': 'prepared', 'submitted': False, 'mode': 'Task',
                    'model': 'Neon', 'conversation_context': 'fresh_task_no_chips_observed',
                    'receipt_id': receipt_data['receipt_id'],
                    'prompt_sha256': receipt_data['prompt_sha256'], 'prompt_length': 5}, None
        if args[0] == 'send':
            return {'ok': True, 'state': 'submission_observed', 'submitted': True, 'running': True,
                    'evidence': 'stop_control_and_empty_composer',
                    'prompt_sha256': receipt_data['prompt_sha256'], 'pid': 123}, None
        return {}, None

    helper._invoke = fake_invoke
    await helper.prepare(str(prompt), str(tmp_path / 'priv' / 'new_receipt.json'))
    assert calls[0][:1] == ('new',)
    assert '--min-idle-seconds' in calls[0] and '5.0' in calls[0]
    assert '--auto-activate' in calls[0]
    assert '--restore-previous-app' not in calls[0]
    assert '--allow-background-running' in calls[0]

    calls.clear()
    await helper.send(str(prompt), str(receipt))
    assert calls[0][0] == 'send'
    assert '--restore-previous-app' in calls[0]
    assert '--auto-activate' in calls[0]
