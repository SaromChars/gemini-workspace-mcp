"""Deterministic authorization-lease/revocation interleavings with offline fake native UI."""
import asyncio
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

from gemini_workspace_mcp.capabilities import CredentialFile
from .test_native_approval_control import Harness


def run_in_thread(awaitable_factory):
    return asyncio.to_thread(lambda: asyncio.run(awaitable_factory()))


@pytest.mark.parametrize('action', ['cancel', 'accept'])
async def test_revoke_after_reservation_prevents_lease_creation(tmp_path, monkeypatch, action):
    h = Harness(tmp_path)
    await h.start()
    event = h.store.report(h.task_id, h.task_id, 'event-1', 'completed',
                           '2026-12-01T00:00:00+00:00', 'synthetic')
    original_connect = h.store.connect
    reserved = threading.Event()
    release = threading.Event()
    writes = []
    advance_thread = []
    gated = False

    @contextmanager
    def controlled_connect():
        nonlocal gated
        with original_connect() as db:
            yield db
        if threading.get_ident() != advance_thread[0] or gated:
            return
        with original_connect() as db:
            row = db.execute("SELECT authorization_file FROM host_approval_attempts WHERE state='reserved'").fetchone()
        if row:
            gated = True
            assert not Path(row['authorization_file']).exists()
            reserved.set()
            if not release.wait(5):
                raise AssertionError('test did not release reservation gate')

    original_write = CredentialFile.write
    def track_write(self, data):
        writes.append(self.path)
        return original_write(self, data)

    monkeypatch.setattr(h.store, 'connect', controlled_connect)
    monkeypatch.setattr(CredentialFile, 'write', track_write)
    def advance():
        advance_thread.append(threading.get_ident())
        return asyncio.run(h.controller.advance(h.task_id, timeout_seconds=5))
    worker = asyncio.create_task(asyncio.to_thread(advance))
    try:
        assert await asyncio.to_thread(reserved.wait, 3)
        if action == 'cancel':
            await h.controller.cancel(h.task_id)
        else:
            h.controller.accept(h.task_id, event['cursor'], {'accepted': True}, revoke=True)
        release.set()
        result = await worker
        assert result['revoked']
        assert writes == []
        assert h.helper.approve_calls == 0
        assert not list((h.policy.private_dir / h.task_id).glob('approval-authorization-*.json'))
    finally:
        release.set()
        await worker


async def test_cancel_after_lease_commit_removes_file_before_helper_press(tmp_path, monkeypatch):
    h = Harness(tmp_path)
    await h.start()
    committed = threading.Event()
    release = threading.Event()
    paths = []
    async def paused_approve(receipt_file, prompt_file, approval_file, *, model):
        paths.append(Path(approval_file))
        assert paths[0].exists()
        committed.set()
        assert await asyncio.to_thread(release.wait, 5)
        assert not paths[0].exists()
        return {'state': 'blocked', 'error_code': 'authorization_unavailable'}
    monkeypatch.setattr(h.helper, 'approve', paused_approve)
    worker = asyncio.create_task(run_in_thread(lambda: h.controller.advance(h.task_id, timeout_seconds=5)))
    try:
        assert await asyncio.to_thread(committed.wait, 3)
        result = await h.controller.cancel(h.task_id)
        assert result['revoked'] and not paths[0].exists()
        release.set()
        await worker
        assert not list((h.policy.private_dir / h.task_id).glob('approval-authorization-*.json'))
    finally:
        release.set()
        await worker
