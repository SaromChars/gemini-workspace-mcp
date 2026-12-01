"""stdio MCP adapter. The trusted launcher binds exactly one registered task."""
import errno
import json
import sqlite3

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent, ToolAnnotations

from .policy import Fault
from .workspace import Workspace


def response(data: dict, error: bool = False) -> CallToolResult:
    return CallToolResult(content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=True))],
                          structuredContent=data, isError=error)


def failure(exc: Exception) -> CallToolResult:
    if isinstance(exc, Fault):
        code, message = exc.code, str(exc)
    elif isinstance(exc, OSError):
        code = {errno.ENOENT: 'not_found', errno.ELOOP: 'unsafe_path', errno.ENOTDIR: 'unsafe_path',
                errno.EACCES: 'permission_denied', errno.EPERM: 'permission_denied',
                errno.EEXIST: 'write_conflict'}.get(exc.errno, 'io_error')
        message = 'filesystem operation refused or unavailable'
    else:
        code, message = 'storage_error', 'control store operation failed'
    return response({'ok': False, 'error': {'code': code, 'message': message}}, True)


def invoke(fn, *args, **kwargs) -> CallToolResult:
    try:
        return response({'ok': True, **fn(*args, **kwargs)})
    except (Fault, OSError, sqlite3.Error) as exc:
        return failure(exc)


READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)
REPORT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)


def create_server(store, task_id: str) -> FastMCP:
    if store.task(task_id).get('authorization_mode') == 'capability':
        raise Fault('capability_required', 'capability tasks require the persistent serve entry point')
    workspace = Workspace(store, task_id)
    server = FastMCP('gemini-workspace', instructions=(
        'This stdio process is bound to one host-registered task. Use only its named roots. '
        'No shell execution, network access, registration or host wake adapter is exposed. '
        'A stored event is pending pickup and does not mean the originating agent resumed.'), log_level='WARNING')

    @server.tool(annotations=READ)
    def task_info() -> CallToolResult:
        """Inspect this process-bound task and its enforced workspace permissions."""
        def info():
            task = store.task(task_id)
            return {**task, 'transport': 'stdio', 'command_execution': False, 'host_wake_adapter': False,
                    'symlinks': 'denied', 'max_file_bytes': 1024 * 1024}
        return invoke(info)

    @server.tool(annotations=READ)
    def workspace_list(root: str, pattern: str = '*', limit: int = 200) -> CallToolResult:
        """List regular file paths matching a glob, bounded by entries and results. No symlinks or .git."""
        return invoke(workspace.list, root, pattern, limit)

    @server.tool(annotations=READ)
    def workspace_search(root: str, query: str, pattern: str = '*', limit: int = 100) -> CallToolResult:
        """Search literal UTF-8 text with file paths, line numbers, excerpts and explicit truncation."""
        return invoke(workspace.search, root, query, pattern, limit)

    @server.tool(annotations=READ)
    def workspace_read(root: str, path: str, start_line: int = 1, end_line: int | None = None) -> CallToolResult:
        """Read a relative UTF-8 file (up to 1 MiB), at most 1000 lines, with SHA-256 for safe updates."""
        return invoke(workspace.read, root, path, start_line, end_line)

    @server.tool(annotations=WRITE)
    def workspace_write(root: str, path: str, content: str, expected_sha256: str | None = None) -> CallToolResult:
        """Create a file with null digest; update only with its current digest. Read-only tasks reject writes."""
        return invoke(workspace.write, root, path, content, expected_sha256)

    @server.tool(annotations=REPORT)
    def task_report(task_id: str, dedup_key: str, kind: str, observed_at: str, summary: str,
                    needed_input: str = '', evidence: list[str] | None = None) -> CallToolResult:
        """Persist blocked/completed/failed with a stable dedup key. Target comes only from trusted registration."""
        return invoke(store.report, workspace.task_id, task_id, dedup_key, kind, observed_at, summary, needed_input, evidence)

    @server.tool(annotations=READ)
    def task_events(after: int = 0, limit: int = 50) -> CallToolResult:
        """Read this task's durable events after a cursor. No cross-task lookup or wake receipt."""
        return invoke(store.events, task_id, after, limit, active=True)

    @server.tool(annotations=READ)
    async def task_wait(after: int = 0, timeout_seconds: float = 30) -> CallToolResult:
        """Wait up to 30 seconds for this task's events. Cancellable; timeout preserves the cursor."""
        try:
            return response({'ok': True, **await store.wait(task_id, after, timeout_seconds, active=True)})
        except (Fault, OSError, sqlite3.Error) as exc:
            return failure(exc)

    return server
