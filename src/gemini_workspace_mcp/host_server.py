"""Trusted host MCP, isolated from the Gemini-facing capability tool surface."""
import fcntl
import logging
import os
import sqlite3
import stat
from typing import Literal

from pydantic import BaseModel, ConfigDict
from contextlib import contextmanager

from mcp.types import CallToolResult, ToolAnnotations

from .persistent import PrivateFastMCP
from .policy import Fault
from .server import READ, failure, invoke, response

ADMIN = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)
ADVANCE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)


class NativeWriteRule(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    root: str
    path: str
    operation: Literal['create', 'update']
    expected_sha256: str | None


NATIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True)


@contextmanager
def exclusive_host(store):
    """One live controller owns recovery decisions for this control database."""
    fd = os.open(store.directory / 'host-controller.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise Fault('invalid_state', 'host lock must be an owner-only regular file')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Fault('host_already_running', 'another host controller already owns this control directory') from exc
        yield
    finally:
        os.close(fd)


def create_host_server(controller):
    server = PrivateFastMCP('gemini-workspace-host', instructions=(
        'Trusted host control plane. This endpoint must never be configured in Gemini. '
        'Requests are bounded by the immutable installation policy. Credentials are private files and never returned. '
        'Queues require an active caller; no background worker or automatic chat wake exists. '
        'Model reports, host acceptance, authorization revocation, native stop and folder cleanup are distinct states. '
        'Never retry an unknown submission or release another task slot based only on a model completion event.'),
        log_level='WARNING')
    logging.disable(logging.CRITICAL)

    async def async_invoke(method, *args, **kwargs):
        try:
            return response({'ok': True, **await method(*args, **kwargs)})
        except (Fault, OSError, sqlite3.Error) as exc:
            return failure(exc)

    @server.tool(annotations=ADMIN)
    def host_task_create(request_key: str, contract: str, roots: dict[str, str], mode: str,
                         ttl_seconds: int, origin_id: str, native_write_rules: list[NativeWriteRule] = [],
                         model: str | None = None, effort: str | None = None) -> CallToolResult:
        """Idempotently create a queued task within policy. No capability or private prompt is returned."""
        return invoke(controller.create, request_key, contract, roots, mode, ttl_seconds, origin_id,
                      [rule.model_dump() for rule in native_write_rules], model=model, effort=effort)

    @server.tool(annotations=NATIVE)
    async def host_task_submit(task_id: str, request_key: str, async_dispatch: bool = False) -> CallToolResult:
        """Admit the FIFO head to a native slot, or enqueue for background FIFO dispatch when async_dispatch=True."""
        return await async_invoke(controller.submit, task_id, request_key, async_dispatch=async_dispatch)

    @server.tool(annotations=ADVANCE)
    async def host_task_advance(task_id: str, after: int = 0, timeout_seconds: float = 30) -> CallToolResult:
        """Bounded native progress: at most one explicitly preauthorized write approval, then event wait. May change UI."""
        return await async_invoke(controller.advance, task_id, after, timeout_seconds)

    @server.tool(annotations=READ)
    def host_task_status(task_id: str) -> CallToolResult:
        """Read persisted lifecycle state without touching native UI."""
        return invoke(controller.status, task_id)

    @server.tool(annotations=READ)
    async def host_task_wait(task_id: str, after: int = 0, timeout_seconds: float = 30) -> CallToolResult:
        """Bounded event wait for the active host; no background polling after this call returns."""
        return await async_invoke(controller.wait, task_id, after, timeout_seconds)

    @server.tool(annotations=READ)
    def host_task_result(task_id: str, after: int = 0, limit: int = 50) -> CallToolResult:
        """Retrieve persisted model events for host verification, including after authorization revocation."""
        return invoke(controller.result, task_id, after, limit)

    @server.tool(annotations=READ)
    def host_task_read(task_id: str, root: str, path: str, start_line: int = 1,
                       end_line: int | None = None) -> CallToolResult:
        """Read an active host task's policy-bound artifact for independent verification; no arbitrary paths."""
        return invoke(controller.read, task_id, root, path, start_line, end_line)

    @server.tool(annotations=ADMIN)
    def host_task_accept(task_id: str, cursor: int, receipt: dict, revoke: bool = True) -> CallToolResult:
        """Persist the host's non-secret receipt and atomically acknowledge/revoke. Does not prove native stop."""
        return invoke(controller.accept, task_id, cursor, receipt, revoke=revoke)

    @server.tool(annotations=NATIVE)
    async def host_task_cancel(task_id: str) -> CallToolResult:
        """Revoke immediately; stop a possible native activity only through its bound helper receipt."""
        return await async_invoke(controller.cancel, task_id)

    @server.tool(annotations=NATIVE)
    async def host_task_reconcile(task_id: str, wait_seconds: float = 0) -> CallToolResult:
        """Recheck native identity/stop evidence; optional wait_seconds (0-20) polls until terminal stop or timeout."""
        return await async_invoke(controller.reconcile, task_id, wait_seconds=wait_seconds)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False))
    def host_task_apply(task_id: str) -> CallToolResult:
        """Commit staged files after full preflight, rule, and CAS checks with idempotent create recovery; returns metadata only."""
        return invoke(controller.apply, task_id)

    @server.tool(annotations=ADVANCE)
    async def host_task_run(request_key: str, contract: str, roots: dict[str, str], mode: str,
                            ttl_seconds: int, origin_id: str, native_write_rules: list[NativeWriteRule] = [],
                            wait_seconds: float = 30, auto_accept: bool = False,
                            model: str | None = None, effort: str | None = None) -> CallToolResult:
        """Composite entry: idempotently create, submit, wait/advance (up to 30s), and optionally accept+revoke on completion."""
        return await async_invoke(
            controller.run_task, request_key, contract, roots, mode, ttl_seconds, origin_id,
            [rule.model_dump() for rule in native_write_rules], wait_seconds=wait_seconds, auto_accept=auto_accept,
            model=model, effort=effort,
        )

    return server
