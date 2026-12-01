"""Tests for v2 long-lived installation baseline, advance card-wait loop, and refresh-attestation."""
import asyncio
import hashlib
import json
import time
from pathlib import Path

import pytest

from gemini_workspace_mcp.installation_identity import validate_attestation
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.resident_manage import refresh_attestation
from gemini_workspace_mcp.store import Store
from .test_native_approval_control import install_test_identity, harness as _approval_harness

harness = _approval_harness


def test_v2_long_lived_attestation_accepts_null_expiry_and_pid_but_enforces_guards(tmp_path):
    store = Store(tmp_path / 'control')
    private = tmp_path / 'private'
    private.mkdir(mode=0o700)
    ident = install_test_identity(store, private)
    data = {
        **ident['data'],
        'version': 2,
        'app_pid': None,
        'issued_at_unix': time.time() - 86400,  # 24h ago (>900s v1 limit)
        'expires_at_unix': None,
    }
    att_path = private / 'att-v2.json'
    att_path.write_text(json.dumps(data, sort_keys=True))
    att_path.chmod(0o600)
    sha = hashlib.sha256(att_path.read_bytes()).hexdigest()

    loaded = validate_attestation(str(att_path), sha, store)
    assert loaded['version'] == 2
    assert loaded['app_pid'] is None
    assert loaded['expires_at_unix'] is None
    assert loaded['_sha256'] == sha

    # Tampering with any guarded file still fails closed.
    ident['registry'].write_text('tampered registry')
    with pytest.raises(Fault) as exc:
        validate_attestation(str(att_path), sha, store)
    assert exc.value.code == 'approval_attestation_guard_changed'


def test_refresh_attestation_upgrades_v1_to_v2_and_updates_policy(tmp_path):
    store = Store(tmp_path / 'control')
    private = tmp_path / 'private'
    private.mkdir(mode=0o700)
    ident = install_test_identity(store, private)
    policy_path = private / 'policy.json'
    policy_data = {
        'version': 1,
        'private_dir': str(private),
        'native_approval_attestation': str(ident['path']),
        'native_approval_attestation_sha256': ident['sha256'],
    }
    policy_path.write_text(json.dumps(policy_data, sort_keys=True))
    policy_path.chmod(0o600)

    res = refresh_attestation(str(store.directory), str(policy_path))
    assert res['version'] == 2
    assert res['canonical_tool'] == ident['canonical_tool']
    updated_policy = json.loads(policy_path.read_text())
    assert updated_policy['native_approval_attestation'] == res['attestation_path']
    assert updated_policy['native_approval_attestation_sha256'] == res['attestation_sha256']
    loaded = validate_attestation(res['attestation_path'], res['attestation_sha256'], store)
    assert loaded['version'] == 2 and loaded['expires_at_unix'] is None and loaded['app_pid'] is None


def test_advance_loops_from_no_card_to_approval_within_single_call(harness):
    async def run():
        # Upgrade harness identity to v2 with null app_pid & null expires_at_unix.
        data = {
            **harness.identity['data'],
            'version': 2,
            'app_pid': None,
            'issued_at_unix': time.time() - 7200,
            'expires_at_unix': None,
        }
        v2_path = harness.policy.private_dir / 'identity-v2.json'
        v2_path.write_text(json.dumps(data, sort_keys=True))
        v2_path.chmod(0o600)
        v2_sha = hashlib.sha256(v2_path.read_bytes()).hexdigest()
        harness.policy.native_approval_attestation = v2_path
        harness.policy.native_approval_attestation_sha256 = v2_sha
        harness.identity['path'] = v2_path
        harness.identity['sha256'] = v2_sha

        await harness.start()
        original_inspect = harness.helper.inspect_approval
        calls = {'n': 0}

        async def delayed_card(receipt_file, prompt_file, output_file, *, model):
            calls['n'] += 1
            harness.helper.no_pending = (calls['n'] == 1)
            return await original_inspect(receipt_file, prompt_file, output_file, model=model)

        harness.helper.inspect_approval = delayed_card
        result = await harness.controller.advance(harness.task_id, after=0, timeout_seconds=5)
        assert calls['n'] >= 2
        assert result['native_approval']['status'] == 'approved'
        assert result['native_approval']['attempt_count'] == 1

    asyncio.run(run())
