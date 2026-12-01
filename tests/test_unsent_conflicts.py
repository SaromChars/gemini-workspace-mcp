"""No-effect metadata cannot erase contradictory task evidence."""
from pathlib import Path

import pytest

from .test_unsent_recovery import Harness


@pytest.mark.parametrize('conflict', ['event', 'receipt', 'marker', 'admission'])
async def test_no_effect_keeps_slot_on_contradiction(tmp_path, conflict):
    h = Harness(tmp_path)
    task_id = h.create()
    async def contradicted(*args, **kwargs):
        if conflict == 'event':
            h.store.report(task_id, task_id, 'unexpected', 'blocked', '2026-12-01T00:00:00+00:00', 'unexpected evidence')
        elif conflict == 'admission':
            with h.store.connect() as db:
                db.execute('UPDATE host_jobs SET send_admitted=1 WHERE task_id=?', (task_id,))
        else:
            name = 'native-receipt.json' if conflict == 'receipt' else 'native-receipt.attempts'
            (h.policy.private_dir / task_id / name).write_text('unexpected evidence')
        return {'preparation_verified': False, 'submitted': False, 'native_phase': 'prepare_new',
                'preparation_no_effect': True, 'ui_mutation_possible': False,
                'unsent_verified': True, 'send_attempted': False,
                'state': 'blocked', 'error_code': 'accessibility_permission_required'}
    h.helper.prepare = contradicted
    result = await h.controller.submit(task_id, 'submit-one')
    assert result['state'] == 'recovery_required' and result['slot_held']
    assert result['error_code'] == 'preparation_evidence_conflict'
    assert result['first_failure_code'] == 'accessibility_permission_required'
