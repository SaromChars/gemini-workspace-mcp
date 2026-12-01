import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone


def test_trusted_cli_lifecycle_and_failed_serve_keeps_stdout_clean(tmp_path):
    root = tmp_path / 'workspace'
    root.mkdir()
    state = tmp_path / 'control'
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    base = [sys.executable, '-m', 'gemini_workspace_mcp', '--state-dir', str(state)]
    def run(*arguments, expected_code=0):
        result = subprocess.run([*base, *arguments], capture_output=True, text=True, timeout=10)
        assert result.returncode == expected_code, result.stderr
        return result
    registered = run('register', '--task-id', 'cli-task', '--root', f'work={root}', '--mode', 'read_only',
                     '--expires-at', expires, '--origin-host', 'codex', '--origin-id', 'cli-origin')
    config = json.loads(registered.stdout)
    assert registered.stderr == '' and config['ok'] and config['task_id'] == 'cli-task'
    assert config['origin'] == {'host': 'codex', 'id': 'cli-origin'}
    events = json.loads(run('events', '--task-id', 'cli-task').stdout)
    assert events['events'] == [] and events['next_cursor'] == 0
    waited = json.loads(run('wait', '--task-id', 'cli-task', '--timeout-seconds', '0.01').stdout)
    assert waited['timed_out'] and waited['events'] == []
    revoked = json.loads(run('revoke', '--task-id', 'cli-task').stdout)
    assert revoked['revoked']
    denied = run('serve', '--task-id', 'cli-task', expected_code=1)
    assert denied.stdout == ''
    assert json.loads(denied.stderr)['error']['code'] == 'revoked'
