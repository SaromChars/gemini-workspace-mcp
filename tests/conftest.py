from datetime import datetime, timedelta, timezone

import pytest

from gemini_workspace_mcp.store import Store
from gemini_workspace_mcp.workspace import Workspace


@pytest.fixture
def sandbox(tmp_path):
    root = tmp_path / 'workspace'
    root.mkdir()
    (root / 'sample.txt').write_text('first\nneedle 中文\nthird\n', encoding='utf-8')
    store = Store(tmp_path / 'control')
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    config = store.register('task-a', {'work': str(root)}, 'read_write', expiry, 'codex', 'origin-a')
    return store, Workspace(store, 'task-a'), root, config
