"""Stable stdio tool surface. Every invocation carries one short-lived bearer."""
import asyncio
from contextvars import ContextVar
import logging
import json
import sys
from io import TextIOWrapper

import anyio
from mcp.server.stdio import stdio_server

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult

from .capabilities import AuthorizedStore, contains_secret, redact, reject_secret
from .installation_tool import load_installation_tool
from .diagnostics import TraceSession, bind_span, fault_code
from .policy import Fault
from .server import READ, WRITE, REPORT, failure, invoke, response
from .workspace import Workspace


class PrivateInput:
    def __init__(self, stream):
        self.stream = stream

    async def __aiter__(self):
        async for line in self.stream:
            try:
                message = json.loads(line)
                if isinstance(message, dict) and (contains_secret(message.get('id')) or message.get('id') == '[REDACTED_CAPABILITY]'):
                    # Forbidden secret correlation ids must neither be echoed nor
                    # authorize the original operation. Ordinary ids are unchanged.
                    line = json.dumps({'jsonrpc': '2.0', 'id': '[REDACTED_CAPABILITY]',
                                       'method': 'invalid_secret_request_id'}) + '\n'
            except (ValueError, TypeError):
                pass  # SDK emits a fixed protocol error, with payload logging disabled.
            yield line


class PrivateOutput:
    def __init__(self, stream):
        self.stream = stream

    async def write(self, value):
        return await self.stream.write(redact(value))

    async def flush(self):
        return await self.stream.flush()


_authorized_task_id: ContextVar[str | None] = ContextVar('authorized_task_id', default=None)


class PrivateFastMCP(FastMCP):
    async def run_stdio_async(self):
        stdin = PrivateInput(anyio.wrap_file(TextIOWrapper(sys.stdin.buffer, encoding='utf-8')))
        stdout = PrivateOutput(anyio.wrap_file(TextIOWrapper(sys.stdout.buffer, encoding='utf-8')))
        async with stdio_server(stdin=stdin, stdout=stdout) as (read_stream, write_stream):
            await self._mcp_server.run(read_stream, write_stream, self._mcp_server.create_initialization_options())

    async def call_tool(self, name, arguments):
        trace = getattr(self, '_safe_trace', None)
        if trace is None:
            trace = self._safe_trace = TraceSession('backend')
        try:
            request_id = self._mcp_server.request_context.request_id
        except LookupError:
            request_id = None  # Direct local invocations have no SDK request context.
        span = trace.handler(name, request_id)
        with bind_span(span):
            span.emit('handler_start')
            try:
                result = await self._private_call_tool(name, arguments)
            except asyncio.CancelledError:
                span.emit('handler_cancel', 'cancelled')
                raise
            except BaseException:
                span.emit('handler_end', 'other_fault')
                raise
            error = result.structuredContent.get('error', {}) if result.isError and isinstance(result.structuredContent, dict) else {}
            span.emit('handler_end', fault_code(error.get('code')) if result.isError else 'ok')
            return result

    async def _private_call_tool(self, name, arguments):
        # SDK validation exceptions may contain the entire input dictionary.
        # Never send them back to the model or forward them to request logs.
        token = _authorized_task_id.set(None)
        try:
            try:
                if not isinstance(arguments, dict):
                    raise Fault('invalid_input', 'tool arguments must be an object')
                reject_secret({key: value for key, value in arguments.items() if key != 'capability'})
                result = await super().call_tool(name, arguments)
                if isinstance(result, CallToolResult) and result.structuredContent is not None:
                    clean = redact(result.structuredContent)
                    if clean != result.structuredContent:
                        clean['secrets_redacted'] = True
                    final_result = response(clean, bool(result.isError))
                else:
                    final_result = response({'ok': False, 'error': {'code': 'invalid_result', 'message': 'tool result unavailable'}}, True)
            except Fault as exc:
                final_result = failure(exc)
            except Exception:
                final_result = response({'ok': False, 'error': {'code': 'invalid_input',
                                                              'message': 'tool name or arguments are invalid'}}, True)
            authed_task = _authorized_task_id.get()
            metrics_store = getattr(self, '_metrics_store', None)
            if authed_task is not None and metrics_store is not None and isinstance(arguments, dict):
                try:
                    req_payload = {key: value for key, value in arguments.items() if key != 'capability'}
                    req_bytes = len(json.dumps(req_payload, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
                    if isinstance(final_result, CallToolResult) and final_result.structuredContent is not None:
                        resp_bytes = len(json.dumps(final_result.structuredContent, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
                    else:
                        resp_bytes = 0
                    metrics_store.record_tool_metric(
                        authed_task,
                        name,
                        req_bytes,
                        resp_bytes,
                        is_error=bool(getattr(final_result, 'isError', False)),
                    )
                except Exception:
                    pass
            return final_result
        finally:
            _authorized_task_id.reset(token)


def create_persistent_server(store):
    installation = load_installation_tool(store)
    server = PrivateFastMCP('gemini-workspace', instructions=(
        'This is a persistent connection with no default task. Every tool requires task_id and capability. '
        'The capability is a secret bearer, not a conversation identity. Never print, save or report it. '
        'Use only roots and permissions returned by task_info. No shell, network or host wake tools exist. '
        'Only the trusted host can issue grants, acknowledge results and revoke access.'), log_level='WARNING')
    server._metrics_store = store
    # SDK session validation can log malformed request payloads before a tool
    # handler is called. This dedicated stdio process emits protocol errors only.
    logging.disable(logging.CRITICAL)

    def run(task_id, capability, operation):
        def execute():
            scoped = AuthorizedStore(store, task_id, capability)
            _authorized_task_id.set(task_id)
            return operation(scoped)
        return invoke(execute)

    @server.tool(annotations=READ)
    def task_info(task_id: str, capability: str) -> CallToolResult:
        """Inspect only the task authorized by this secret capability; never return the credential."""
        return run(task_id, capability, lambda scoped: {
            **scoped.task(task_id), 'transport': 'stdio', 'command_execution': False,
            'host_wake_adapter': False, 'symlinks': 'denied', 'max_file_bytes': 1024 * 1024})

    @server.tool(annotations=READ)
    def workspace_list(task_id: str, capability: str, root: str, pattern: str = '*', limit: int = 200) -> CallToolResult:
        """List regular files in one authorized named root; no symlinks or .git."""
        return run(task_id, capability, lambda scoped: Workspace(scoped, task_id).list(root, pattern, limit))

    @server.tool(annotations=READ)
    def workspace_search(task_id: str, capability: str, root: str, query: str,
                         pattern: str = '*', limit: int = 100) -> CallToolResult:
        """Search bounded literal UTF-8 content in one authorized root."""
        return run(task_id, capability, lambda scoped: Workspace(scoped, task_id).search(root, query, pattern, limit))

    @server.tool(annotations=READ)
    def workspace_read(task_id: str, capability: str, root: str, path: str,
                       start_line: int = 1, end_line: int | None = None) -> CallToolResult:
        """Read a relative UTF-8 file with SHA-256; capability is never included in output."""
        return run(task_id, capability, lambda scoped: Workspace(scoped, task_id).read(root, path, start_line, end_line))

    def _check_write_rules(scoped, task_id, root, path, expected_sha256):
        rules = scoped.task_write_rules(task_id)
        if not rules:
            return
        operation = 'create' if expected_sha256 is None else 'update'
        candidate = {'root': root, 'path': path, 'operation': operation, 'expected_sha256': expected_sha256}
        if candidate not in rules:
            raise Fault('approval_target_denied', 'write target is outside the task native_write_rules')

    @server.tool(annotations=WRITE)
    def workspace_write(task_id: str, capability: str, root: str, path: str, content: str,
                        expected_sha256: str | None = None) -> CallToolResult:
        """Create or hash-check an update inside a read_write grant; do not put credentials in files."""
        def do_write(scoped):
            _check_write_rules(scoped, task_id, root, path, expected_sha256)
            return Workspace(scoped, task_id).write(root, path, content, expected_sha256)
        return run(task_id, capability, do_write)

    if installation is not None:
        server.add_tool(workspace_write, name=installation['canonical_tool'], annotations=WRITE)

    @server.tool(annotations=REPORT)
    def task_stage_file(task_id: str, capability: str, root: str, path: str, content: str,
                        expected_sha256: str | None = None) -> CallToolResult:
        """Stage a file write in task-private storage without modifying workspace files; host_task_apply commits it."""
        import hashlib
        def do_stage(scoped):
            _check_write_rules(scoped, task_id, root, path, expected_sha256)
            Workspace(scoped, task_id).preflight_write(root, path, content, expected_sha256)
            encoded = content.encode('utf-8')
            digest = hashlib.sha256(encoded).hexdigest()
            return scoped.stage_file(task_id, root, path, content, digest, expected_sha256, len(encoded))
        return run(task_id, capability, do_stage)

    @server.tool(annotations=REPORT)
    def task_report(task_id: str, capability: str, dedup_key: str, kind: str, observed_at: str,
                    summary: str, needed_input: str = '', evidence: list[str] | None = None) -> CallToolResult:
        """Persist blocked/completed/failed for this grant. Do not include capability in evidence or summary."""
        return run(task_id, capability, lambda scoped: scoped.report(
            task_id, task_id, dedup_key, kind, observed_at, summary, needed_input, evidence))

    @server.tool(annotations=READ)
    def task_events(task_id: str, capability: str, after: int = 0, limit: int = 50) -> CallToolResult:
        """Read this active grant's durable events. Host receipts do not mean a chat was resumed."""
        return run(task_id, capability, lambda scoped: scoped.events(task_id, after, limit, active=True))

    @server.tool(annotations=READ)
    async def task_wait(task_id: str, capability: str, after: int = 0, timeout_seconds: float = 30) -> CallToolResult:
        """Wait up to 30 seconds, rechecking the capability on each poll; cancellable."""
        try:
            scoped = AuthorizedStore(store, task_id, capability)
            _authorized_task_id.set(task_id)
            return response({'ok': True, **await scoped.wait(task_id, after, timeout_seconds, active=True)})
        except (Fault, OSError) as exc:
            return failure(exc)

    return server
