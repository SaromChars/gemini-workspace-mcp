"""Host-only prompt preparation keeps bearers out of protocol and audit output."""
import hashlib
import json
import os
import stat
import subprocess
import sys

import pytest

from gemini_workspace_mcp.prompts import prepare_prompt
from .test_persistent import GrantFixture, denied, no_secret


@pytest.fixture
def prepared(tmp_path):
    grants = GrantFixture(tmp_path)
    grants.grant()
    contract = tmp_path / 'contract.txt'
    contract.write_text('Read sample.txt and create result.json only in the work root.\n')
    private = tmp_path / 'prompts'
    private.mkdir(mode=0o700)
    return grants, contract, private / 'task.txt'


def test_private_prompt_has_authorization_and_exact_tool_contract_without_public_echo(prepared):
    grants, contract, output = prepared
    result = prepare_prompt(grants.store, grants.files['grant-a'], contract, output)
    no_secret(result, grants.tokens.values())
    content = output.read_text()
    if grants.tokens['grant-a'] not in content:
        pytest.fail('Private prompt did not receive the task bearer', pytrace=False)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert result['sha256'] == hashlib.sha256(output.read_bytes()).hexdigest()
    assert result['utf8_bytes'] == len(output.read_bytes())
    for name in ('task_info', 'workspace_list', 'workspace_search', 'workspace_read', 'workspace_write',
                 'task_report', 'task_events', 'task_wait'):
        assert name + '(task_id, capability' in content
    assert contract.read_text() in content
    # Prompt directories remain protected from future grants, even for new tasks.
    denied(lambda: grants.store.register('new', {'leak': str(output.parent)}, 'read_only',
                                         grants.expiry, 'codex', 'origin-new'))
    denied(lambda: prepare_prompt(grants.store, grants.files['grant-a'], contract, output))


@pytest.mark.parametrize('case', ['revoked', 'wide_credential', 'workspace_output', 'capability_in_contract',
                                 'overlong', 'empty', 'linked_output', 'linked_credential'])
def test_prompt_refuses_unsafe_or_inactive_inputs(prepared, case):
    grants, contract, output = prepared
    credential = grants.files['grant-a']
    if case == 'revoked':
        grants.store.revoke('grant-a')
    elif case == 'wide_credential':
        credential.chmod(0o644)
    elif case == 'workspace_output':
        output = grants.roots['grant-a'] / 'prompt.txt'
    elif case == 'capability_in_contract':
        contract.write_text(grants.tokens['grant-a'])
    elif case == 'overlong':
        contract.write_text('x' * (128 * 1024))
    elif case == 'empty':
        contract.write_text(' ')
    elif case == 'linked_output':
        output.symlink_to(contract)
    else:
        alias = credential.with_name('alias.json')
        alias.symlink_to(credential)
        credential = alias
    denied(lambda: prepare_prompt(grants.store, credential, contract, output))
    if case != 'linked_output':
        assert not output.exists()


def test_prompt_cli_metadata_is_safe_and_error_does_not_print_secret(prepared):
    grants, contract, output = prepared
    command = [sys.executable, '-m', 'gemini_workspace_mcp', '--state-dir', str(grants.store.directory),
               'prepare-prompt', '--capability-file', str(grants.files['grant-a']),
               '--contract-file', str(contract), '--output-file', str(output)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    no_secret(result.stdout + result.stderr, grants.tokens.values())
    assert result.returncode == 0 and json.loads(result.stdout)['prompt_file'] == str(output)
    failed = subprocess.run(command, capture_output=True, text=True, timeout=10)
    no_secret(failed.stdout + failed.stderr, grants.tokens.values())
    assert failed.returncode != 0 and failed.stdout == ''


def test_prompt_includes_transient_retry_and_unconfirmed_reporting_contract(prepared):
    grants, contract, output = prepared
    result = prepare_prompt(grants.store, grants.files['grant-a'], contract, output)
    no_secret(result, grants.tokens.values())
    content = output.read_text()
    for clause in (
        'If it remains unavailable after the transient-error retries below',
        'TRANSIENT TRANSPORT RETRY:',
        'REMOTE_TOOL_DEVICE_UNREACHABLE',
        'dedup_conflict',
        'task_stage_file',
        'task_events',
        'event_stored: "unconfirmed"',
    ):
        assert clause in content
