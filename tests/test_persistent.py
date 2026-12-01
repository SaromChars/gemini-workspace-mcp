"""Persistent capability and host receipt contracts; never print bearer values."""
import hashlib
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.store import Store

OBSERVED = '2026-12-01T00:00:00+00:00'


def no_secret(value, secrets):
    rendered = value if isinstance(value, (str, bytes)) else json.dumps(value, default=str)
    for secret in secrets:
        needle = secret.encode() if isinstance(rendered, bytes) else secret
        if needle in rendered:
            pytest.fail('A bearer capability leaked into public output or storage', pytrace=False)


def denied(call):
    try:
        call()
    except (Fault, OSError):
        return
    pytest.fail('An operation requiring refusal unexpectedly succeeded', pytrace=False)


class GrantFixture:
    # Default object repr deliberately contains no file payloads or secrets.
    def __init__(self, base):
        self.base = base
        self.store = Store(base / 'control')
        self.private = base / 'private'
        self.private.mkdir(mode=0o700)
        self.receipts = base / 'receipts'
        self.receipts.mkdir(mode=0o700)
        self.roots = {}
        self.tokens = {}
        self.files = {}
        self.expiry = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()

    def grant(self, task='grant-a', mode='read_write'):
        root = self.base / task
        root.mkdir(exist_ok=True)
        (root / 'sample.txt').write_text(task + ' data\n', encoding='utf-8')
        credential = self.private / (task + '.json')
        result = self.store.grant(task, {'work': str(root)}, mode, self.expiry,
                                  'codex', 'origin-' + task, str(credential))
        payload = json.loads(credential.read_text())
        self.tokens[task] = payload['capability']
        self.roots[task] = root
        self.files[task] = credential
        no_secret(result, self.tokens.values())
        return result

    def event(self, task='grant-a', key='event-1'):
        return self.store.report(task, task, key, 'completed', OBSERVED, 'result ready', evidence=['sample.txt'])

    def receipt(self, name='receipt.json', body='{"accepted":true}\n'):
        path = self.receipts / name
        path.write_text(body, encoding='utf-8')
        return path, hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def grants(tmp_path):
    return GrantFixture(tmp_path)


def test_grant_private_file_digest_storage_and_restart(grants):
    config = grants.grant()
    file = grants.files['grant-a']
    token = grants.tokens['grant-a']
    if not token.startswith('gwmcp_') or len(token) < 49:
        pytest.fail('Grant lacks the required high-entropy capability shape', pytrace=False)
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert stat.S_IMODE(file.parent.stat().st_mode) == 0o700
    no_secret(config, [token])
    for file in grants.store.directory.iterdir():
        if file.is_file():
            no_secret(file.read_bytes(), [token])
    restored = Store(grants.store.directory)
    authorized = restored.authorize('grant-a', token)
    no_secret(authorized, [token])
    assert authorized['task_id'] == 'grant-a'
    assert authorized['origin'] == {'host': 'codex', 'id': 'origin-grant-a'}


def test_grant_is_immutable_and_cannot_become_legacy(grants):
    grants.grant()
    before = hashlib.sha256(grants.files['grant-a'].read_bytes()).hexdigest()
    denied(lambda: grants.store.grant('grant-a', {'work': str(grants.roots['grant-a'])}, 'read_only', grants.expiry,
                                      'codex', 'other-origin', str(grants.private / 'replacement.json')))
    denied(lambda: grants.store.register('grant-a', {'work': str(grants.roots['grant-a'])}, 'read_write',
                                         grants.expiry, 'codex', 'origin-grant-a'))
    assert hashlib.sha256(grants.files['grant-a'].read_bytes()).hexdigest() == before
    assert not (grants.private / 'replacement.json').exists()


@pytest.mark.parametrize('bad_location', ['existing', 'symlink', 'wide_parent', 'work_root', 'control', 'linked_parent'])
def test_credential_file_creation_rejects_unsafe_locations(grants, bad_location):
    root = grants.base / 'work'
    root.mkdir()
    path = grants.private / 'candidate.json'
    if bad_location == 'existing':
        path.write_text('keep existing')
    elif bad_location == 'symlink':
        target = grants.private / 'target'
        target.write_text('keep existing')
        path.symlink_to(target)
    elif bad_location == 'wide_parent':
        parent = grants.base / 'wide'
        parent.mkdir(mode=0o755)
        parent.chmod(0o755)
        path = parent / 'candidate.json'
    elif bad_location == 'work_root':
        path = root / 'candidate.json'
        root.chmod(0o700)
    elif bad_location == 'control':
        path = grants.store.directory / 'candidate.json'
    elif bad_location == 'linked_parent':
        parent = grants.base / 'linked-private'
        parent.symlink_to(grants.private, target_is_directory=True)
        path = parent / 'candidate.json'
    denied(lambda: grants.store.grant('candidate', {'work': str(root)}, 'read_only', grants.expiry,
                                      'codex', 'origin', str(path)))
    denied(lambda: grants.store.task('candidate'))
    if bad_location in ('existing', 'symlink'):
        assert path.read_text() == 'keep existing'
    else:
        assert not path.exists()


def test_grant_deadline_is_bounded_to_twenty_four_hours(grants):
    root = grants.base / 'work'
    root.mkdir()
    for hours in (-1, 25):
        expiry = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
        target = grants.private / ('invalid' + str(hours) + '.json')
        denied(lambda: grants.store.grant('invalid', {'work': str(root)}, 'read_only', expiry, 'codex', 'origin', str(target)))
        assert not target.exists()


def test_existing_credential_directory_cannot_become_task_root(grants):
    grants.grant()
    denied(lambda: grants.store.register('legacy', {'work': str(grants.private)}, 'read_only', grants.expiry, 'codex', 'origin'))
    denied(lambda: grants.store.grant('another', {'work': str(grants.private)}, 'read_write', grants.expiry,
                                      'codex', 'origin', str(grants.receipts / 'another.json')))
    assert not (grants.receipts / 'another.json').exists()


def test_capabilities_are_task_scoped_and_concurrently_reusable(grants):
    grants.grant('grant-a')
    grants.grant('grant-b')
    for task, cap in [('grant-b', grants.tokens['grant-a']), ('grant-a', grants.tokens['grant-b']),
                      ('unknown', grants.tokens['grant-a']), ('grant-a', ''), ('grant-a', 'gwmcp_' + 'x' * 43)]:
        denied(lambda: grants.store.authorize(task, cap))
    def worker(index):
        task = 'grant-a' if index % 2 else 'grant-b'
        return grants.store.authorize(task, grants.tokens[task])['task_id']
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(worker, range(16)))
    assert results.count('grant-a') == results.count('grant-b') == 8
    grants.store.revoke('grant-a')
    denied(lambda: grants.store.authorize('grant-a', grants.tokens['grant-a']))
    assert grants.store.authorize('grant-b', grants.tokens['grant-b'])['task_id'] == 'grant-b'
    denied(lambda: grants.store.authorize('grant-b', grants.tokens['grant-a']))


def test_expired_capability_is_rechecked_after_restart(grants, monkeypatch):
    grants.grant()
    monkeypatch.setattr('gemini_workspace_mcp.store.now', lambda: '9999-01-01T00:00:00+00:00')
    denied(lambda: grants.store.authorize('grant-a', grants.tokens['grant-a']))
    denied(lambda: Store(grants.store.directory).authorize('grant-a', grants.tokens['grant-a']))


def test_ack_receipt_idempotency_origin_and_atomic_revoke(grants):
    grants.grant()
    event = grants.event()
    receipt, checksum = grants.receipt()
    first = grants.store.ack('grant-a', event['cursor'], str(receipt), checksum, revoke=True)
    no_secret(first, grants.tokens.values())
    assert first['host_received'] is True
    denied(lambda: grants.store.authorize('grant-a', grants.tokens['grant-a']))
    duplicate = grants.store.ack('grant-a', event['cursor'], str(receipt), checksum, revoke=True)
    no_secret(duplicate, grants.tokens.values())
    assert duplicate['host_received'] is True
    stored = Store(grants.store.directory).events('grant-a')['events'][0]
    assert stored['delivery_status'] == 'host_received'
    assert stored['delivery_accepted'] is True and stored['agent_resumed'] is False
    assert stored['origin'] == {'host': 'codex', 'id': 'origin-grant-a'}
    different, different_sha = grants.receipt('different.json', '{"accepted":"different"}\n')
    denied(lambda: grants.store.ack('grant-a', event['cursor'], str(different), different_sha))


@pytest.mark.parametrize('failure', ['digest', 'wrong_task', 'unknown_cursor', 'inside_root', 'symlink', 'hardlink', 'fifo', 'large', 'binary'])
def test_failed_ack_never_revokes_or_marks_received(grants, failure):
    grants.grant('grant-a')
    grants.grant('grant-b')
    event = grants.event()
    receipt, checksum = grants.receipt()
    task, cursor = 'grant-a', event['cursor']
    if failure == 'digest':
        checksum = '0' * 64
    elif failure == 'wrong_task':
        task = 'grant-b'
    elif failure == 'unknown_cursor':
        cursor += 1000
    elif failure == 'inside_root':
        receipt = grants.roots['grant-a'] / 'receipt.json'
        receipt.write_text('receipt')
        checksum = hashlib.sha256(receipt.read_bytes()).hexdigest()
    elif failure == 'symlink':
        link = grants.receipts / 'link'
        link.symlink_to(receipt)
        receipt = link
    elif failure == 'hardlink':
        os.link(receipt, grants.receipts / 'hardlink')
    elif failure == 'fifo':
        receipt.unlink()
        os.mkfifo(receipt)
    elif failure == 'large':
        receipt.write_bytes(b'x' * (1024 * 1024 + 1))
        checksum = hashlib.sha256(receipt.read_bytes()).hexdigest()
    elif failure == 'binary':
        receipt.write_bytes(b'\xff')
        checksum = hashlib.sha256(receipt.read_bytes()).hexdigest()
    denied(lambda: grants.store.ack(task, cursor, str(receipt), checksum, revoke=True))
    assert grants.store.authorize('grant-a', grants.tokens['grant-a'])['task_id'] == 'grant-a'
    assert grants.store.authorize('grant-b', grants.tokens['grant-b'])['task_id'] == 'grant-b'
    stored = grants.store.events('grant-a')['events'][0]
    assert stored['delivery_status'] == 'pending_pickup' and not stored['delivery_accepted']


def test_ack_without_revoke_keeps_capability_live(grants):
    grants.grant()
    event = grants.event()
    receipt, checksum = grants.receipt()
    grants.store.ack('grant-a', event['cursor'], str(receipt), checksum)
    assert grants.store.authorize('grant-a', grants.tokens['grant-a'])['task_id'] == 'grant-a'
    grants.store.revoke('grant-a')
    assert grants.store.events('grant-a')['events'][0]['delivery_status'] == 'host_received'


def test_authorized_workspace_rechecks_before_publication(grants, monkeypatch):
    from gemini_workspace_mcp.capabilities import AuthorizedStore
    from gemini_workspace_mcp.workspace import Workspace
    grants.grant()
    proxy = AuthorizedStore(grants.store, 'grant-a', grants.tokens['grant-a'])
    workspace = Workspace(proxy, 'grant-a')
    original_authorize = grants.store.authorize
    checks = 0
    def revoke_on_second_check(task_id, capability):
        nonlocal checks
        checks += 1
        if checks == 2:
            grants.store.revoke(task_id)
        return original_authorize(task_id, capability)
    monkeypatch.setattr(grants.store, 'authorize', revoke_on_second_check)
    denied(lambda: workspace.write('work', 'not-published.txt', 'must not be written'))
    assert not (grants.roots['grant-a'] / 'not-published.txt').exists()
    assert not list(grants.roots['grant-a'].glob('.gwmcp-*'))


def test_failed_private_file_write_rolls_back_task_and_cleans_own_file(grants, monkeypatch):
    from gemini_workspace_mcp.capabilities import CredentialFile
    root = grants.base / 'rollback-work'
    root.mkdir()
    path = grants.private / 'rollback.json'
    original_write = CredentialFile.write
    def failing_write(self, data):
        original_write(self, data)
        raise OSError('injected write failure')
    monkeypatch.setattr(CredentialFile, 'write', failing_write)
    denied(lambda: grants.store.grant('rollback', {'work': str(root)}, 'read_only', grants.expiry, 'codex', 'origin', str(path)))
    assert not path.exists()
    denied(lambda: grants.store.task('rollback'))


def test_ack_revoke_transaction_rolls_back_on_database_failure(grants):
    import sqlite3
    grants.grant()
    event = grants.event()
    receipt, checksum = grants.receipt()
    with grants.store.connect() as db:
        db.execute("CREATE TRIGGER test_refuse_revoke BEFORE UPDATE OF revoked ON tasks BEGIN SELECT RAISE(ABORT, 'test transaction failure'); END")
    try:
        grants.store.ack('grant-a', event['cursor'], str(receipt), checksum, revoke=True)
    except sqlite3.Error:
        pass
    else:
        pytest.fail('Injected database failure should abort ack/revoke', pytrace=False)
    assert grants.store.authorize('grant-a', grants.tokens['grant-a'])['task_id'] == 'grant-a'
    stored = grants.store.events('grant-a')['events'][0]
    assert stored['delivery_status'] == 'pending_pickup' and not stored['delivery_accepted']


def test_grant_abort_does_not_delete_replacement_credential_file(grants, monkeypatch):
    from gemini_workspace_mcp.capabilities import CredentialFile
    root = grants.base / 'work'
    root.mkdir()
    path = grants.private / 'failed.json'
    original_write = CredentialFile.write
    def replaced_during_failure(self, data):
        original_write(self, data)
        self.path.rename(self.path.with_suffix('.uncommitted'))
        self.path.write_text('replacement owned by another operation')
        raise OSError('injected publication failure')
    monkeypatch.setattr(CredentialFile, 'write', replaced_during_failure)
    denied(lambda: grants.store.grant('failed', {'work': str(root)}, 'read_only', grants.expiry, 'codex', 'origin', str(path)))
    assert path.read_text() == 'replacement owned by another operation'
    orphan = json.loads(path.with_suffix('.uncommitted').read_text())
    denied(lambda: grants.store.authorize('failed', orphan['capability']))
    denied(lambda: grants.store.task('failed'))
