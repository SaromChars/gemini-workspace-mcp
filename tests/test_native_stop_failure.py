"""A failed native turn can prove stop without falsely reporting completion."""
import json
from unittest.mock import AsyncMock

import pytest

from .test_native_helper import helper, prepared


@pytest.mark.parametrize('changes,accepted', [
    ({}, True),
    ({'completion_observed': True}, False),
    ({'failure_observed': False}, False),
    ({'failure_observed': None}, False),
    ({'stop_basis': None}, False),
    ({'stop_basis': 'native_completed_turn'}, False),
    ({'identity_verified': False}, False),
    ({'receipt_id': 'other'}, False),
    ({'prompt_sha256': '0' * 64}, False),
    ({'message_binding': 'some_message'}, False),
])
async def test_failed_turn_stop_binding(helper, changes, accepted):
    adapter, prompt, receipt, _ = helper
    record = prepared(prompt)
    receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
    evidence = {'ok': True, 'state': 'task_stopped_verified', 'task_stopped_verified': True,
                'identity_verified': True, 'receipt_id': record['receipt_id'],
                'prompt_sha256': record['prompt_sha256'], 'message_binding': 'latest_unique_user_message',
                'completion_observed': False, 'failure_observed': True, 'stop_basis': 'native_failed_turn', **changes}
    adapter._invoke = AsyncMock(return_value=(evidence, None))
    result = await adapter.status(receipt, prompt)
    assert result['stop_verified'] is accepted
    if accepted:
        assert result['failure_observed'] is True and result['completion_observed'] is False
        assert result['stop_basis'] == 'native_failed_turn'
