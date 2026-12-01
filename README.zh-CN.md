# gemini-workspace-mcp

[English](README.md) | 简体中文

[![Platform: macOS Only](https://img.shields.io/badge/platform-macOS%20Only-000000.svg?logo=apple)](#平台支持与环境要求)
[![Python 3.11–3.14](https://img.shields.io/badge/python-3.11--3.14-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![MCP SDK 1.26](https://img.shields.io/badge/MCP-1.26.0-4A154B.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**把 Gemini Mac App 的任务模式彻底用起来——给 Gemini 装上一套本地可用的工程脚手架！**

原生的 **Gemini Mac App** 拥有强大的任务模式（Task Mode）推理与执行能力，但在真实代码仓库中直接用它干活，往往会遇到不少实际阻力：手工派发提示词繁琐、目录权限颗粒度粗、频繁弹出写入确认框，也缺少程序化的生命周期管理与调用审计。

`gemini-workspace-mcp` 正是为补齐这块工程底座而打造。它作为一套**任务级本地工作区 MCP 服务与常驻守护进程**，为原生 Gemini Mac App 补齐双通道隔离、逐任务短时凭据、零弹窗暂存写入、多会话并发调度与客观 MCP 调用观测，让开发者和外部编排 Agent 能够真正把**编码、方案规划与代码审查**任务放心地委派给它。

> **最快上手方式 —— 直接把这个仓库链接发给你的 AI Agent（Codex / Claude Code / Antigravity / Cursor）即可：**
> ```text
> 请阅读 https://github.com/SaromChars/gemini-workspace-mcp（以及 AGENT_GUIDE.md），帮我自动安装并配置 gemini-workspace-mcp，需要我在 macOS 或 Gemini App 界面里点击的步骤请给出精确指引。
> ```
> Agent 会自动完成本地构建、守护进程部署和 JSON 配置，并提示你完成必须的界面授权步骤。详见 [AGENT_GUIDE.md](AGENT_GUIDE.md)。

---

## 核心特性

- **双通道隔离** — 通过独立的 `0600` Unix Domain Socket（`h.sock` 与 `w.sock`）和单一 SQLite 控制库，将可信的 **宿主控制面（`serve-host`）** 与 **工作区执行面（`serve`）** 彻底隔离。
- **逐任务短时凭据（Bearer Capability）** — Worker 每次工具调用都必须携带绑定任务的 `task_id` 与短时 `capability`；授权限定在显式目录根（`read_only` 或 `read_write`）与 TTL 内，验收或取消后立即撤销。
- **零弹窗暂存写入** — Worker 通过 `task_stage_file` 将改动暂存到任务私有 SQLite 存储，宿主侧通过 `host_task_apply` 校验策略并执行 SHA-256 预检与单文件原子替换落盘，避免触发原生确认弹窗（不提供跨文件事务或针对外部编辑器的跨进程锁）。
- **多会话并发与异步 FIFO 队列** — 支持可配置并发槽位（`max_concurrent_tasks`）、非阻塞排队（`async_dispatch=True`）及后台调度器；支持仅在 Gemini 位于前台时生效的空闲保护（`idle_guard_seconds`），避免打断用户当前输入。
- **客观单任务 MCP 调用指标（`mcp_metrics`）** — 统计每个任务已完成的授权 Worker handler 调用次数、错误次数、分工具明细，以及去除 `capability` 后的规范化请求 JSON 与脱敏 `structuredContent` JSON 的 UTF-8 字节数（不含被取消调用及 handler 前的 SDK 参数校验错误）。由于原生 Gemini Mac App 不暴露服务端 token 用量，`official_model_tokens` 明确保留为 `null`，不做估算或伪造。

---

## 系统架构

由单一常驻守护进程统一协调可信宿主编排端（`serve-host`）、原生 Swift 辅助功能助手（`gemini-task`）以及运行在 Gemini Mac App 内的 Worker MCP 端点（`serve`）：

```mermaid
flowchart LR
    HostAgent["宿主 / 协调 Agent"] <-->|stdio| HostProxy["serve-host (stdio 代理)"]
    HostProxy <-->|"h.sock (0600 UDS)"| Daemon["常驻后端\n(SQLite + FIFO 调度器)"]
    Daemon <-->|"stdin/stdout JSON"| SwiftHelper["gemini-task (Swift AX 助手)"]
    SwiftHelper <-->|"macOS AppKit / AX"| GeminiApp["原生 Gemini Mac App"]
    GeminiApp <-->|"stdio"| WorkerProxy["serve (stdio 代理)"]
    WorkerProxy <-->|"w.sock (0600 UDS)"| Daemon
```

**典型任务闭环：** `host_task_create`（签发有界授权）→ `host_task_submit`（派发或入队至 Gemini Mac App）→ Worker 通过 `serve` 读取代码、暂存改动并通过 `task_report` 上报结果 → `host_task_apply` 与 `host_task_accept`（原子落盘并撤销任务凭据）。

---

## 平台支持与环境要求

> **仅支持 macOS**（完整 Gemini Mac App 委派链路）。

| 组件 | 要求 | 说明 |
| --- | --- | --- |
| **操作系统** | macOS (Apple Silicon / Intel) | 原生助手（[GeminiTask.swift](tools/gemini-app/GeminiTask.swift)）依赖 AppKit 与 macOS Accessibility（`AXUIElement`），常驻进程由 `launchd` 托管。核心 POSIX 文件描述符模块（`store.py`、`workspace.py`、`persistent.py`）使用标准 POSIX API（macOS 走 `O_NOFOLLOW_ANY`）。 |
| **原生客户端** | Gemini Mac App | 已在 `1.150.3.1601` 验证。 |
| **系统权限** | 辅助功能（Accessibility / TCC） | 运行 `gemini-task` 进行 UI 准备与提交的上下文需要辅助功能权限。 |
| **Python** | `>=3.11, <3.15` | 已在 Python `3.13.15` 与 `mcp==1.26.0` 下验证。 |
| **构建工具** | `uv`、Swift 编译器（`swiftc`） | `uv` 用于依赖锁定与 wheel 构建；如需重编 `gemini-task` 需使用 `swiftc`。 |

---

## 快速开始

### 1. 克隆与构建

```sh
git clone https://github.com/SaromChars/gemini-workspace-mcp.git
cd gemini-workspace-mcp
uv sync --locked
uv build --wheel --out-dir dist .
```

创建独立运行环境、安装 wheel 及其依赖，并编译原生 Swift 辅助功能助手：

```sh
BASE="$HOME/.local/share/gemini-workspace-mcp"
HOST_PRIVATE="$HOME/.local/state/gemini-workspace-mcp-host"
mkdir -p -m 0700 "$BASE" "$BASE/runtime" "$BASE/control" "$BASE/run" \
  "$HOST_PRIVATE" "$HOST_PRIVATE/bin" "$HOST_PRIVATE/run" "$HOST_PRIVATE/logs"

uv venv "$BASE/runtime/env" --python 3.13
uv pip install --python "$BASE/runtime/env/bin/python" dist/gemini_workspace_mcp-0.8.1-py3-none-any.whl

swiftc -O -framework Cocoa -framework ApplicationServices \
  tools/gemini-app/GeminiTask.swift -o "$HOST_PRIVATE/bin/gemini-task"
chmod 0700 "$HOST_PRIVATE/bin/gemini-task"
shasum -a 256 "$HOST_PRIVATE/bin/gemini-task"
```

### 2. 配置 `policy.json` 与 `daemon.json`

`$HOST_PRIVATE/policy.json`（权限 `0600`）—— 将 `helper_sha256` 填入上一步输出的 SHA-256 摘要，并将 `$HOME` 替换为实际绝对路径：

```json
{
  "version": 1,
  "origin_host": "local",
  "private_dir": "$HOME/.local/state/gemini-workspace-mcp-host",
  "helper_path": "$HOME/.local/state/gemini-workspace-mcp-host/bin/gemini-task",
  "helper_sha256": "<64-hex-sha256-of-gemini-task>",
  "helper_timeout_seconds": 20,
  "max_ttl_seconds": 3600,
  "max_queue": 8,
  "requests_per_minute": 30,
  "model": "Neon",
  "allowed_roots": {
    "work": {
      "path": "$HOME/workspace",
      "mode": "read_write"
    }
  },
  "max_concurrent_tasks": 3,
  "idle_guard_seconds": 5.0,
  "auto_activate_app": true,
  "restore_previous_app": true,
  "enable_background_dispatcher": true
}
```

> 写入 JSON 配置文件时，请将 `$HOME` 替换为实际绝对路径（JSON 不展开环境变量）。
>
> 可选模型策略字段：可在 `"model"` 之外按需配置 `"allowed_models"`（如 `["Hydrogen", "Neon", "Carbon"]`，省略时默认为 `[model]`）和 `"default_model"`（须包含在 `allowed_models` 中，省略时默认为 `model`）。

`$BASE/control/daemon.json`（权限 `0600`）：

```json
{
  "version": 1,
  "worker_socket": "$HOME/.local/share/gemini-workspace-mcp/run/w.sock",
  "host_socket": "$HOME/.local/state/gemini-workspace-mcp-host/run/h.sock",
  "policy_file": "$HOME/.local/state/gemini-workspace-mcp-host/policy.json"
}
```

### 3. 启动常驻守护进程（`launchd`）

```sh
"$BASE/runtime/env/bin/python" -I -m gemini_workspace_mcp --state-dir "$BASE/control" daemon launchagent \
  --label local.gemini-workspace-mcp \
  --python "$BASE/runtime/env/bin/python" \
  --output "$HOST_PRIVATE/local.gemini-workspace-mcp.plist" \
  --log-dir "$HOST_PRIVATE/logs"

install -m 0600 "$HOST_PRIVATE/local.gemini-workspace-mcp.plist" "$HOME/Library/LaunchAgents/local.gemini-workspace-mcp.plist"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.gemini-workspace-mcp.plist"
"$BASE/runtime/env/bin/python" -I -m gemini_workspace_mcp --state-dir "$BASE/control" daemon status
```

### 4. 接入 MCP 客户端

- **Worker 客户端（Gemini Mac App 本地 MCP）** — 在 Gemini Mac App **设置（⌘,）→ 个性化智能服务 → 关联的应用 → 自定义 → 本地 MCP** 中按以下参数创建（请将 `<you>` 替换为本机用户名绝对路径）：
  - **Name（必须固定）：** `gemini-workspace` *（默认任务提示词及 `policy.json` 的 `native_server_name` 均默认匹配该名称，不可随意改名）*
  - **命令（Command）：**
    ```sh
    /Users/<you>/.local/share/gemini-workspace-mcp/runtime/env/bin/python -I -m gemini_workspace_mcp --state-dir /Users/<you>/.local/share/gemini-workspace-mcp/control serve
    ```
  - **Allow full file access：** 保持 **关闭（OFF）**

- **Host 客户端（`mcpServers` JSON 配置）** — 添加到你的编排端 MCP 客户端（Codex、Claude Code、Antigravity、Cursor 等；将 `<you>` 替换为本机用户名；Host 侧键名 `gemini_delegation` 可按需自定义）：
  ```json
  {
    "mcpServers": {
      "gemini_delegation": {
        "command": "/Users/<you>/.local/share/gemini-workspace-mcp/runtime/env/bin/python",
        "args": [
          "-I",
          "-m",
          "gemini_workspace_mcp",
          "--state-dir",
          "/Users/<you>/.local/share/gemini-workspace-mcp/control",
          "serve-host",
          "--policy",
          "/Users/<you>/.local/state/gemini-workspace-mcp-host/policy.json"
        ]
      }
    }
  }
  ```

  > **给编排 Agent 的操作指南：** 请阅读 [AGENT_GUIDE.md](AGENT_GUIDE.md)，内含标准 5 步委派闭环、并发派发模式、`contract` 提示词模板与故障恢复手册。

### 5. 必需权限配置（macOS 与 Gemini App）

1. **macOS 辅助功能（Accessibility / TCC）**：
   - 在 **系统设置 → 隐私与安全性 → 辅助功能** 中授权实际运行 UI 自动化的宿主进程 / 已编译的 `gemini-task` 二进制（或手工调试时的终端）。未授权时，`host_task_submit` 会直接返回 `accessibility_permission_required`。
2. **Gemini Mac App 本地 MCP 与关联文件夹**：
   - 在 Gemini Mac App **设置 → 自定义本地 MCP** 中添加上方的 `serve` 命令，并保持 **`Allow full file access` 关闭（OFF）**。
   - 在 Gemini 的 **关联的文件夹（Connected Folders）** 中仅添加 **`$BASE`（`$HOME/.local/share/gemini-workspace-mcp`）**，以便沙箱内的 Gemini 执行隔离 Python 并连接 `$BASE/run/w.sock`。
   - **不要**将 `$HOST_PRIVATE`（`$HOME/.local/state/gemini-workspace-mcp-host`）关联给 Gemini，确保 `policy.json`、任务凭据与宿主回执完全隔离；目标业务代码目录也无需连给 Gemini（文件读写统一经由后端代理）。
3. **POSIX 文件权限（Fail-Closed 校验）**：
   - `$BASE/control`、`$BASE/run`、`$HOST_PRIVATE`、`$HOST_PRIVATE/run` 必须为当前用户所有且权限为 `0700`；`policy.json`、`daemon.json` 与 LaunchAgent `.plist` 必须为 `0600`；`gemini-task` 必须为 `0700`。

---

## MCP 工具参考

### Host 控制面工具（`serve-host`）

| 工具 | 说明 |
| --- | --- |
| `host_task_create` | 创建有界任务，绑定根目录（`read_only` / `read_write`）、TTL、可选逐任务 `model`（`effort` 目前仅可省略或传 `null`，传入 `low`/`medium`/`high` 等将 fail-closed 返回 `effort_unsupported`）与私有 prompt/capability 文件。 |
| `host_task_submit` | 立即提交任务至 Gemini Mac App，或通过 `async_dispatch=True` 异步入队。 |
| `host_task_advance` | 轮询事件并按 `native_write_rules` 自动推进原生写卡确认。 |
| `host_task_status` | 查询任务状态、队列/槽位占用、`reporting` 摘要与 `mcp_metrics`。 |
| `host_task_wait` | 阻塞长轮询等待 Worker 持久事件（最长 30 秒）。 |
| `host_task_result` | 读取任务持久事件、状态与指标，不修改状态。 |
| `host_task_read` | 从可信宿主侧读取已授权任务根内的文件。 |
| `host_task_apply` | 校验策略与 SHA-256 前置条件后，将 `task_stage_file` 暂存的改动原子写入工作区。 |
| `host_task_accept` | 写入事件接收回执并可选撤销任务授权与释放槽位（`revoke=True`）。 |
| `host_task_cancel` | 请求取消任务、撤销凭据并清理槽位状态。 |
| `host_task_reconcile` | 在提交或停止状态不确定时核对原生客户端实际状态。 |
| `host_task_run` | 一站式确定性入口：create（支持可选 `model`；`effort` 仅可省略或传 `null`）→ submit → wait/advance → 可选 apply 与 accept。 |

### Worker 工作面工具（`serve`）

所有 Worker 工具均需携带 `task_id` 与 `capability`。

| 工具 | 说明 |
| --- | --- |
| `task_info` | 查看当前任务的根目录、权限模式与限制（绝不返回凭据）。 |
| `workspace_list` | 列出已授权命名根下的普通文件。 |
| `workspace_search` | 在已授权根内执行有界字面量 UTF-8 内容搜索。 |
| `workspace_read` | 按行读取 UTF-8 文件切片并返回完整文件 SHA-256 摘要。 |
| `task_stage_file` | 将新建/更新文件写入任务私有暂存区，供宿主调用 `host_task_apply` 落盘。 |
| `workspace_write` | 在 `read_write` 授权下直接执行带摘要校验的文件新建/更新。 |
| `task_report` | 基于 `dedup_key` 幂等持久化 `blocked` / `completed` / `failed` 事件。 |
| `task_events` | 读取当前有效授权下的持久事件。 |
| `task_wait` | 可取消的事件轮询，每次轮询都会重新校验凭据有效性。 |

---

## 安全模型与明确边界

- **路径与链接安全**：拒绝目录穿越（`..`）、绝对路径、符号链接（`O_NOFOLLOW_ANY` / 逐级目录 fd 校验）、多硬链接文件、特殊文件以及 `.git` 组件。
- **无命令执行与网络工具**：Worker 工具面不提供 shell 执行、HTTP 服务或宿主唤醒能力。
- **凭据保护**：`capability` 不进入日志和 `mcp_metrics` 字节统计，`PrivateOutput` 会对输出中的意外凭据回显自动脱敏。
- **非目标（Non-Goals）**：本服务**不是**操作系统级沙箱，不能限制 Gemini Mac App 自带的内建工具或同 UID 本地进程；也不会估算或伪造官方模型 token 消耗。

---

## 开发与测试

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q
```

### 详细文档

- [Agent 委派与调用指南（AGENT_GUIDE.md）](AGENT_GUIDE.md)
- [更新日志（CHANGELOG）](CHANGELOG.md)
- [Native Swift Helper 说明](tools/gemini-app/README.md)

---

## License

[MIT](LICENSE)
