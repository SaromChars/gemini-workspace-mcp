"""Tests for P0 slot recovery / release-slot CLI and P1 reconcile bounded wait."""
import asyncio
import json
import subprocess
import sys

import pytest

from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.resident_manage import release_slot
from .test_unsent_recovery import Harness


def test_cancel_releases_slot_on_prepare_new_unsent_failure(tmp_path):
    async def run():
        h = Harness(tmp_path)
        h.helper.prepare_result = {
            'preparation_verified': False,
            'submitted': False,
            'preparation_no_effect': False,
            'native_phase': 'prepare_new',
            'helper_stage': 'new_verify_chat',
            'ui_mutation_possible': True,
            'unsent_verified': True,
            'send_attempted': False,
            'error_code': 'fresh_structure_unverified',
        }
        h.helper.unsent_changes = {
            'state': 'blocked',
            'unsent_context_verified': False,
            'error_code': 'fresh_structure_unverified',
        }
        task_id, submitted = await h.failed_prepare()
        assert submitted['native_phase'] == 'prepare_new'
        assert submitted['slot_held'] is True

        # Non-cancel reconcile still stays conservative when native UI is unverified.
        reconciled = h.public(await h.controller.reconcile(task_id))
        assert reconciled['state'] == 'recovery_required'
        assert reconciled['slot_held'] is True

        # Explicit cancel revokes grant and safely releases the slot because prepare_new never pasted.
        cancelled = h.public(await h.controller.cancel(task_id))
        assert cancelled['state'] == 'cancelled'
        assert cancelled['revoked'] is True
        assert cancelled['slot_held'] is False
        assert cancelled['cleanup_pending'] is False
        assert cancelled['recovery_basis'] == 'prepare_new_unsent_before_paste'

    asyncio.run(run())


def test_cancel_keeps_slot_when_prepare_phase_may_have_pasted(tmp_path):
    async def run():
        h = Harness(tmp_path)
        # Default prepare_result uses native_phase='prepare' (paste may have occurred).
        h.helper.unsent_changes = {
            'state': 'blocked',
            'unsent_context_verified': False,
            'error_code': 'fresh_structure_unverified',
        }
        task_id, _ = await h.failed_prepare()
        cancelled = h.public(await h.controller.cancel(task_id))
        assert cancelled['revoked'] is True
        assert cancelled['state'] == 'recovery_required'
        assert cancelled['slot_held'] is True

    asyncio.run(run())


def test_release_slot_enforces_preconditions_and_releases_revoked_slot(tmp_path):
    async def run():
        h = Harness(tmp_path)
        h.helper.prepare_result = None  # normal prepare + send
        task_id = h.create('create-rel')
        submitted = h.public(await h.controller.submit(task_id, 'submit-rel'))
        assert submitted['state'] == 'running' and submitted['slot_held'] is True

        # Missing confirmation -> rejected
        with pytest.raises(Fault) as exc:
            release_slot(h.store.directory, task_id, 'confirmed stopped', False)
        assert exc.value.code == 'confirmation_required'

        # Empty reason -> rejected
        with pytest.raises(Fault) as exc:
            release_slot(h.store.directory, task_id, '   ', True)
        assert exc.value.code == 'invalid_input'

        # Active (not revoked and not expired) -> rejected
        with pytest.raises(Fault) as exc:
            release_slot(h.store.directory, task_id, 'still active', True)
        assert exc.value.code == 'grant_still_active'

        # Revoke grant (simulate unverified stop leaving slot_held=True)
        h.helper.stop_error = 'stop_identity_unavailable'
        cancelled = h.public(await h.controller.cancel(task_id))
        assert cancelled['revoked'] is True and cancelled['slot_held'] is True

        # Now operator-confirmed CLI release succeeds
        proc = subprocess.run(
            [
                sys.executable, '-I', '-m', 'gemini_workspace_mcp',
                '--state-dir', str(h.store.directory),
                'daemon', 'release-slot',
                '--task-id', task_id,
                '--reason', 'operator confirmed native Gemini task stopped',
                '--confirm-native-stopped',
            ],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 0, proc.stderr
        payload = json.loads(proc.stdout)
        assert payload['ok'] is True
        assert payload['task_id'] == task_id
        assert payload['state'] == 'cancelled'
        assert payload['slot_held'] is False
        assert payload['cleanup_pending'] is False
        assert payload['recovery_basis'] == 'operator_confirmed_native_stopped'

        # Slot is now free for a subsequent task
        status = h.public(h.controller.status(task_id))
        assert status['state'] == 'cancelled' and status['slot_held'] is False
        second_id = h.create('create-rel-2')
        second = h.public(await h.controller.submit(second_id, 'submit-rel-2'))
        assert second['state'] == 'running' and second['slot_held'] is True

        # Releasing a task that does not hold the slot -> rejected
        with pytest.raises(Fault) as exc:
            release_slot(h.store.directory, task_id, 'already cleared', True)
        assert exc.value.code == 'slot_not_held'

    asyncio.run(run())


def test_reconcile_wait_seconds_polls_until_stopped_and_validates_bounds(tmp_path):
    async def run():
        h = Harness(tmp_path)
        h.helper.prepare_result = None
        task_id = h.create('create-wait')
        await h.controller.submit(task_id, 'submit-wait')

        # Bounds validation
        for bad in (-1, 21, True, float('nan'), float('inf')):
            with pytest.raises(Fault) as exc:
                await h.controller.reconcile(task_id, wait_seconds=bad)
            assert exc.value.code == 'invalid_input'

        # First status observation returns observation_unverified, second returns stopped
        calls = {'n': 0}

        async def flaky_status(receipt_file, prompt_file=None, *, model):
            calls['n'] += 1
            if calls['n'] == 1:
                return {'state': 'unknown', 'stop_verified': False, 'running_verified': False,
                        'error_code': 'observation_unverified'}
            return {**h.helper.evidence(receipt_file), 'state': 'stopped',
                    'stop_verified': True, 'running_verified': False}

        h.helper.status = flaky_status
        result = h.public(await h.controller.reconcile(task_id, wait_seconds=3))
        assert calls['n'] == 2
        assert result['state'] == 'stopped'
        assert result['slot_held'] is False
        assert result['cleanup_pending'] is False

    asyncio.run(run())


def test_reconcile_wait_seconds_exits_early_on_hard_error(tmp_path):
    async def run():
        h = Harness(tmp_path)
        h.helper.prepare_result = None
        task_id = h.create('create-hard')
        await h.controller.submit(task_id, 'submit-hard')

        calls = {'n': 0}

        async def hard_error_status(receipt, prompt_file=None, *, model):
            calls['n'] += 1
            return {'state': 'unknown', 'stop_verified': False, 'running_verified': False,
                    'error_code': 'accessibility_permission_required'}

        h.helper.status = hard_error_status
        result = h.public(await h.controller.reconcile(task_id, wait_seconds=5))
        assert calls['n'] == 1
        assert result['error_code'] == 'accessibility_permission_required'
        assert result['slot_held'] is True

    asyncio.run(run())


def test_reconcile_wait_seconds_retries_transient_helper_timeout_with_jitter(tmp_path, monkeypatch):
    async def run():
        h = Harness(tmp_path)
        h.helper.prepare_result = None
        task_id = h.create('create-timeout')
        await h.controller.submit(task_id, 'submit-timeout')

        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)

        monkeypatch.setattr(asyncio, 'sleep', fake_sleep)

        calls = {'n': 0}

        async def timeout_then_stopped(receipt_file, prompt_file=None, *, model):
            calls['n'] += 1
            if calls['n'] == 1:
                return {'state': 'unknown', 'stop_verified': False, 'running_verified': False,
                        'error_code': 'helper_timeout'}
            return {**h.helper.evidence(receipt_file), 'state': 'stopped',
                    'stop_verified': True, 'running_verified': False}

        h.helper.status = timeout_then_stopped
        result = h.public(await h.controller.reconcile(task_id, wait_seconds=2))
        assert calls['n'] == 2
        assert len(sleeps) == 1
        assert 0.25 <= sleeps[0] <= 0.5
        assert result['state'] == 'stopped'
        assert result['slot_held'] is False
        assert result['cleanup_pending'] is False

    asyncio.run(run())
