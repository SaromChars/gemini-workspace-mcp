"""Trusted host prompt preparation. Only private files contain the bearer."""
import hashlib
import json
import os
import stat
from pathlib import Path

from .capabilities import CredentialFile, reject_secret
from .installation_tool import valid_write_tool
from .policy import Fault


def read_text_file(value, limit, *, private=False):
    path = Path(value)
    if not path.is_absolute() or path.is_symlink() or path.parent.is_symlink():
        raise Fault('invalid_host_file', 'use an absolute regular host file without symlinks')
    path = path.parent.resolve(strict=True) / path.name
    if private:
        info = path.parent.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise Fault('invalid_host_file', 'credential parent must be owned by this user with mode 0700')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise Fault('invalid_host_file', 'host file must be single-link, regular and within its size limit')
        if private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise Fault('invalid_host_file', 'credential file must be owned by this user with mode 0600')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Fault('invalid_host_file', 'host file exceeds its size limit')
    try:
        content = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise Fault('invalid_host_file', 'host file must be UTF-8') from exc
    if '\x00' in content:
        raise Fault('invalid_host_file', 'host file must not contain NUL')
    return content


def prepare_prompt(store, capability_file, contract_file, output_file, write_tool=None):
    if write_tool is not None and not valid_write_tool(write_tool):
        raise Fault('invalid_write_tool', 'write tool must be an installation-scoped tool name')
    write_name = write_tool or 'workspace_write'
    write_rule = (f'For every workspace write in this task, call only {write_name}. '
                  'Any legacy workspace_write tool name in the task requirements means this alias; '
                  'do not call the legacy tool. If the alias is unavailable, report blocked and stop.'
                  if write_tool else '')
    try:
        credential = json.loads(read_text_file(capability_file, 16384, private=True))
        task_id, capability = credential['task_id'], credential['capability']
    except (ValueError, KeyError, TypeError) as exc:
        raise Fault('invalid_host_file', 'credential file has an invalid structure') from exc
    task = store.authorize(task_id, capability)
    contract = read_text_file(contract_file, 128 * 1024)
    reject_secret(contract)
    if not contract.strip():
        raise Fault('invalid_host_file', 'task contract must not be empty')
    short_tag = task_id[5:13] if task_id.startswith('host-') and len(task_id) >= 13 else task_id[:8]
    prompt = f'''Task ID: {short_tag}. This task ID is very important and must be set as the conversation title.
Do not mention or apologize for conversation titles in your reply; focus solely on executing the task.
This is an authorized native Gemini Task using the persistent gemini-workspace MCP.
Use only that MCP for this task's workspace actions. If it remains unavailable after the transient-error retries below, report the blocker and stop;
do not substitute built-in file tools, a terminal, another MCP, or network access.
First call task_info and check task_id, mode, expiry, and named roots before doing work.
Authorized mode: {task['mode']}; named roots: {json.dumps(list(task['roots']))}; expiry: {task['expires_at']}.

CONFIDENTIAL PER-TASK AUTHORIZATION (tool arguments only; never repeat in answers, files, or reports):
{json.dumps({'task_id': task_id, 'capability': capability}, ensure_ascii=True)}
Every tool call below requires those exact task_id and capability arguments in addition to its listed arguments.
The bearer authorizes this task only. Do not request, enumerate, or guess any other grant.

Available tool arguments:
- task_info(task_id, capability)
- workspace_list(task_id, capability, root, pattern="*", limit=200)
- workspace_search(task_id, capability, root, query, pattern="*", limit=100)
- workspace_read(task_id, capability, root, path, start_line=1, end_line=null)
- task_stage_file(task_id, capability, root, path, content, expected_sha256=null)
  Preferred for read_write: stages file changes non-destructively for host commit after acceptance. Use null for new files; pass current sha256 for updates.
- {write_name}(task_id, capability, root, path, content, expected_sha256=null)
  Fallback direct write for read_write when explicitly required. Use null for new files; read existing files and pass their current sha256 for updates.
- task_report(task_id, capability, dedup_key, kind, observed_at, summary, needed_input="", evidence=[])
- task_events(task_id, capability, after=0, limit=50)
- task_wait(task_id, capability, after=0, timeout_seconds=30)
Use only named roots and relative paths. Never place credentials in content, paths, summaries or evidence.

TASK REQUIREMENTS:
{contract}

AUTHORITATIVE WRITE TOOL FOR THIS TASK:
{write_rule}

TRANSIENT TRANSPORT RETRY:
- Retryable transient transport errors ONLY: REMOTE_TOOL_DEVICE_UNREACHABLE, Client stream disconnected, UNAVAILABLE, or transport timeout.
- Non-retryable errors (stop immediately, never retry): dedup_conflict, revoked or expired capability, permission/path errors, invalid arguments, expected_sha256 or write_conflict.
- Read-only tools (task_info, workspace_list, workspace_search, workspace_read, task_events): on a transient transport error, retry at most 2 times after the initial attempt.
- Write tools: for task_stage_file, private staging is not visible via workspace_read, so never overwrite with different content after an ambiguous timeout (only replay the exact same staging call or report blocked). For direct writes ({write_name}), read the file first and compare current SHA-256 against the original expected_sha256 and the intended content SHA-256: retry with the original expected_sha256 only if current equals original; treat as applied if current equals intended; otherwise stop and report blocked (never refresh expected_sha256 to force-overwrite).
- task_report: on a transient transport error, first call task_events (or task_info) to confirm channel recovery and check whether the event is already stored; if not stored, replay task_report with the identical entire payload (including dedup_key and observed_at) at most 2 retries after the initial attempt (3 total attempts).

REPORTING REQUIREMENTS:
After completing the requested work, call task_report with kind="completed", dedup_key="completed-1",
observed_at as the current ISO 8601 timestamp with timezone, a concise factual summary, needed_input="",
and evidence as a list of relative artifact paths plus their SHA-256 values from actual tool responses.
If blocked or failed, use that kind and dedup_key="blocked-1" or "failed-1", describe the concrete issue
and needed_input, and do not claim completion. Retry a report only with the identical entire payload,
including the same observed_at. Never fabricate file contents, hashes, or tool outcomes.
In your final answer give the business result, event cursor and event_stored without the capability.
If a task_report response is lost and task_events cannot confirm storage, state event_stored: "unconfirmed" in the final answer — never fabricate a cursor or assert event_stored: false without authoritative confirmation.
A stored event is pending_pickup until the host acknowledges it. No automatic host wake is implemented.
Do not revoke or remove shared connections yourself; the trusted host handles lifecycle cleanup.
'''
    if len(prompt.encode('utf-8')) > 128 * 1024:
        raise Fault('prompt_too_large', 'generated prompt exceeds the native helper 128 KiB limit')
    output = CredentialFile(output_file)
    committed = False
    try:
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            store.authorize(task_id, capability)
            store._host_directory(db, output.directory)
            db.execute('INSERT OR IGNORE INTO host_directories(path) VALUES(?)', (str(output.directory),))
            output.write_text(prompt)
        committed = True
        data = prompt.encode('utf-8')
        return {'task_id': task_id, 'prompt_file': str(output.path), 'utf8_bytes': len(data),
                'sha256': hashlib.sha256(data).hexdigest(), 'expires_at': task['expires_at']}
    finally:
        output.close(abort=not committed)
