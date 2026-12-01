# Agent Delegation Guide (`gemini-workspace-mcp`)

This guide is written for **orchestrator AI agents** (Claude Code, Codex, Antigravity, Cursor, or custom MCP hosts) that delegate tasks to the native **Gemini Mac App** via `gemini-workspace-mcp`.

---

## 1. Fixed Naming & Topology

| Side | MCP Server Name | Transport | Required? |
| --- | --- | --- | --- |
| **Worker** (Gemini Mac App Local MCP) | `gemini-workspace` | `serve` → `w.sock` | **MUST be `gemini-workspace`** (matches `prompts.py` and default `native_server_name` in `policy.json`). |
| **Host** (Orchestrator MCP client) | `gemini_delegation` (recommended) | `serve-host --policy ...` → `h.sock` | Host key name can be customized per client. |

- **Never** mix the two surfaces: the orchestrator only calls `host_task_*` tools; Gemini Mac App only calls `task_info`, `workspace_*`, `task_stage_file`, and `task_report`.

---

## 2. Standard 5-Step Delegation Lifecycle

Always prefer **`async_dispatch=True`** on `host_task_submit` so submission is non-blocking and queued in FIFO order.

```text
1. host_task_create(request_key, contract, roots, mode, ttl_seconds, origin_id, model?)
   -> returns task_id (state: "queued")

2. host_task_submit(task_id, request_key="<unique-submit-key>", async_dispatch=True)
   -> enqueues task for the resident background dispatcher

3. host_task_wait(task_id, after=cursor, timeout_seconds=20)   [loop until terminal event]
   -> inspect events[].kind in ("completed", "failed", "blocked")

4. host_task_apply(task_id)   [if mode == "read_write" and files were staged]
   -> validates policy & SHA-256 preconditions, writes staged files atomically

5. host_task_accept(task_id, cursor=event.cursor, receipt={...}, revoke=True)
   -> acknowledges event, revokes capability, and releases the native slot
```

- **Short-task shortcut**: `host_task_run(..., wait_seconds=30, auto_accept=True)` combines steps 1–5 for tasks expected to finish within 30 seconds.
- **Closeout verification**: After `host_task_accept(..., revoke=True)`, always verify `slot_held == false` and `revoked == true` in the response.

---

## 3. Parallel Multi-Task Fan-Out

When `max_concurrent_tasks > 1` (e.g., `3`), you can run Planning / Execution / Review or sharded tasks concurrently:

1. Call `host_task_create` + `host_task_submit(..., async_dispatch=True)` for all `N` tasks upfront (never block between submissions).
2. Poll `host_task_wait` across the `N` tasks until each emits `completed`, `failed`, or `blocked`.
3. For each completed task, call `host_task_apply` (if `read_write`) and `host_task_accept(..., revoke=True)` so every slot is released (`slot_held == false`).

---

## 4. Recommended Worker `contract` Template

Include explicit tool instructions so the Gemini worker stages edits instead of trying to write directly or triggering native confirmation popups:

```text
Task: <clear objective>

Instructions:
1. Call task_info first to confirm your authorized roots and mode.
2. Use workspace_list, workspace_search, and workspace_read to inspect files in root "work".
3. For any file creation or edit (if mode is read_write), call task_stage_file(root="work", path="...", content="...", expected_sha256=...). Do NOT use workspace_write unless explicitly instructed.
4. When done (or if blocked/failed), call task_report(dedup_key="done-1", kind="completed", observed_at="<ISO-8601 UTC>", summary="<concise summary>").
5. Keep your final chat reply concise.
```

---

## 5. Error & Recovery Playbook

| Error / State | Meaning | Agent Action |
| --- | --- | --- |
| `model_unavailable` | Requested `model` is missing or disabled in Gemini Mac App. | Inspect `available_models` and `allowed_models` in `host_task_status`; retry a new task with an available model (or omit `model`). |
| `effort_unsupported` / `invalid_input` on `effort` | Thinking-level control is not implemented for the native app. | Omit `effort` or pass `null`. |
| `accessibility_permission_required` | Helper context lacks macOS Accessibility permission. | Stop and ask the user to grant Accessibility permission in System Settings. |
| `control_missing` | Gemini Mac App is on Settings, minimized, or has no composer window. | Ask the user to close Settings / open the main Gemini window, then retry. |
| `recovery_required` | Submission or preparation outcome is unknown. | Call `host_task_reconcile(task_id, wait_seconds=10)` or `host_task_cancel(task_id)`. **Never** blindly re-create or re-send without reconciling first. |
| Worker MCP not found by Gemini | Worker MCP in Gemini Mac App is missing or not named `gemini-workspace`. | Ask the user to verify the Custom Local MCP name is exactly `gemini-workspace` and `$BASE` is in Connected Folders. |

---

## 6. Hard Agent Invariants

- **Never fabricate token usage**: `mcp_metrics` provides objective MCP tool-call counts, per-tool breakdowns, and UTF-8 request/response bytes (`official_model_tokens` is always `null`). Report `mcp_metrics` as MCP-layer traffic only.
- **Never put secrets in `contract` or `receipt`**: Bearer capabilities and host credentials are managed strictly by the daemon.
- **Never leave slots dangling**: Every finished, failed, or cancelled task must be closed out (`host_task_accept(..., revoke=True)` or `host_task_reconcile` / `host_task_cancel`) so `slot_held` returns to `false`.
