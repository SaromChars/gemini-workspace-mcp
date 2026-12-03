# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Per-task `model` selection (`Hydrogen`, `Neon`, `Carbon`) on `host_task_create` and `host_task_run`, threaded through `HostController`, `NativeHelper`, and `NativeApprovalMixin` to `GeminiTask.swift` (`prepare`, `send`, `status`, `inspect_approval`, `approve`, `stop`).
- Optional `allowed_models` and `default_model` configuration fields in `policy.json` (backward-compatible with the required `model` field; defaults to `[model]` and `model` when omitted).
- Surfacing of `allowed_models` and observed `available_models` in `host_control` (`HostController._public` / `host_task_status`) from helper `prepare_evidence`.
- Native Swift helper (`tools/gemini-app/GeminiTask.swift`) model menu discovery via `modelMenuName` (`、4 <Model>` / `4 <Model>`), tracking enabled choices in `observedAvailableModels` and emitting `available_models` on failure.

### Changed
- Enforced a fail-closed `effort` parameter boundary on `host_task_create` and `host_task_run`: rejects unsupported thinking-effort values (`effort_unsupported` / `invalid_input`) instead of silently ignoring or downgrading them.
- Legacy task rows in SQLite retain their historical `'Neon'` / `effort: null` identity and v0.8.1 request-digest idempotency compatibility (`_freeze_legacy_identity`).
- `GeminiTask.swift` now fails fast with `model_unavailable` (and closes the model menu) when the requested model is missing or disabled, instead of polling until timeout.

### Fixed
- `prompts.py`: added bounded transient transport retry rules (distinguishing retryable stream/timeout errors from non-retryable conflicts/auth errors, verifying `task_events` before idempotent `task_report` replay, and reporting `event_stored: "unconfirmed"` when storage cannot be authoritatively confirmed).
- `host_control.py`: updated `HostController.reconcile(wait_seconds=...)` to use jittered exponential backoff and continue polling within budget across transient `helper_timeout` and `helper_error` responses.

## [0.8.1] - 2026-12-02

### Added
- Initial public release of `gemini-workspace-mcp`.
- **Dual-channel UDS daemon** (`serve-host` over `h.sock` and `serve` over `w.sock`, `0600` socket permissions, single SQLite store, and `launchd` integration).
- **Task-scoped bearer capabilities** (`task_id` + short-lived `capability`, explicit `read_only` / `read_write` root bounds, TTL enforcement, and immediate revocation on accept/cancel).
- **Zero-popup staged file writes** via `task_stage_file` and `host_task_apply` with SHA-256 preflight checks and per-file atomic replacement, plus bounded `native_write_rules` approval via `host_task_advance`.
- **Multi-session concurrency and async FIFO dispatcher** (`max_concurrent_tasks`, `async_dispatch=True`, `enable_background_dispatcher`) with frontmost-only idle guard (`idle_guard_seconds`).
- **Objective per-task telemetry (`mcp_metrics`)** recording completed authorized worker calls, error counts, per-tool breakdowns, and canonical non-capability request / redacted `structuredContent` UTF-8 bytes (with `official_model_tokens` explicitly `null`).

### Fixed
- `resident.py`: initialized `dispatcher_task = None` before entering the `try` block in `serve_daemon` so early startup failures clean up cleanly without `UnboundLocalError`.
- `installation_identity.py`: resolved the worker module guard path canonically (`Path(__file__).with_name('persistent.py').resolve(strict=True)`) alongside `O_NOFOLLOW` parent traversal.
- `deploy.py`: queried package metadata dynamically (`_package_version()`) during wheel unpacking and verified all 9 worker tools during `verify_install`.

### Removed
- Removed an unredacted UI dump debug command from the native helper surface.
