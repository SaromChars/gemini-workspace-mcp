# Gemini Task 原生启动器

此 macOS 辅助功能工具提供 `status`、`inspect`、`inspect-unsent`、`new`、`prepare`、`send`、`observe`、`inspect-approval`、`approve`、`cancel-approval`、`stop` 和 `help`。`prepare` 填写并核对草稿，不发送；`send` 是单独的一次性显式提交，仅接受可核验的无附件、无目录或应用 chip 的新 Task；使用的是等价空上下文，而非持久会话 ID。`stop --prompt-file FILE --receipt PREPARED_RECEIPT` 在核验当前会话消息身份后按下 Stop 按钮（若无法核验会话身份则返回阻塞错误，不误停其他会话）。

使用前在 Gemini 中自行打开合适的干净草稿，并保持目标窗口可访问；从已获 macOS 辅助功能授权的宿主运行。准备和发送时不要改变目标窗口或手工编辑草稿。`new` 默认要求当前窗口无 Stop 控件且草稿为空，传入 `--allow-background-running` 时允许在已有其他后台任务运行时创建新会话；`new` 与 `send` 还支持 `--auto-activate`（主动激活 Gemini 窗口）、`--restore-previous-app`（操作后恢复原前台应用）及 `--min-idle-seconds`（前台输入空闲等待）。变更操作仅支持 `/Applications/Gemini.app` 的 `1.150.3.1601` 版本，要求唯一实例、标准主窗口，且窗口非模态、未最小化。界面结构、中文标签或系统权限变化可能导致失败。

```sh
tools/gemini-app/gemini-task help
tools/gemini-app/gemini-task status
tools/gemini-app/gemini-task inspect
tools/gemini-app/gemini-task new
tools/gemini-app/gemini-task prepare --prompt-file /absolute/prompt.txt --model Neon --receipt /absolute/new-receipt.json
tools/gemini-app/gemini-task send --prompt-file /absolute/prompt.txt --receipt /absolute/new-receipt.json
tools/gemini-app/gemini-task observe --prompt-file /absolute/prompt.txt --receipt /absolute/new-receipt.json
tools/gemini-app/gemini-task stop --receipt /absolute/new-receipt.json
```

模型只能填写 `Hydrogen`、`Neon` 或 `Carbon`；提示词必须是非空 UTF-8 普通文件，最多 128 KiB。`status` 输出 Stop 控件是否可见，以及能够读取到的模式、模型、草稿 SHA-256 和 UTF-8 字节数，不输出正文；控件不可见不证明任务完成。若草稿非空，准备默认在切换模式或模型前停止；确认替换时可传入 `--replace-sha256` 和当前草稿的精确小写 SHA-256。可选 `--timeout` 为 2–45 秒，默认 20 秒。变更操作使用同一个进程级独占锁。

`prepare` 在修改前、填写前后均核验唯一静态文本节点、输入框、模式和无 chip 控件结构，不依赖欢迎文本内容；`new` 会在确认已观察到的新 Chat 结构后切至 Task，并完整核验新 Task 结构。`send` 在发送前两次检查相同结构，并遍历容器拒绝历史行、列表和未支持结构。它不核验全局连接、其他会话或原生工具权限，宿主须另行确认连接和授权。`send` 必须使用本版 `prepare` 生成的私有回执和相同完整提示词文件。该路径设计为检查回执、进程、版本、Task、模型、全文及哈希，并在发送前再次检查当前草稿；按按钮前在 `/private/tmp` 按用户和回执 UUID 持久创建一次性标记，因此复制回执也不能绕过该标记。不要删除标记来重试。结果 `submission_observed` 表示看到 Stop 控件及空草稿，不代表任务完成；`submission_unknown` 表示标记已占用而结果未能确认，应人工取证，不能重试。进程在创建标记后崩溃，即使尚未按按钮也同样不能自动重试。没有标记不能证明没有发生过其他发送方式。

目录选择尚未实现，传入 `--folders` 会在操作 UI 前失败。`--require-enforced-read-only` 同样会提前失败：Gemini 原生工具不受本工具强制只读约束。回执的 `workspace: unchanged_unverified` 表示未验证现有目录，`access: native_tools_not_enforced` 表示未强制限制原生工具；不能据此推断目录隔离或只读权限。

准备回执目标必须不存在，工具在界面变更前以 0600 创建预留文件。成功回执包含随机 ID、模式、模型、提示词哈希及字节数、进程、版本和 `submitted: false`。发生界面变更后失败时会尽力写入 `blocked` 回执；若磁盘写入失败，回执可能不完整，应人工核对当前草稿。错误 JSON 的 `ui_mutation_possible` 表示可能已有界面变化。

包装器通过已安装的 `swiftc` 在用户私有临时缓存中编译，按源码及编译器版本缓存可执行文件；源码变化后重新编译。默认不会在未传 `--auto-activate` 时主动激活 Gemini，但仍需要辅助功能权限和可访问的已绑定窗口。新 Task 检查会核验静态文本节点数量并遍历容器角色以拒绝历史，不读取欢迎文本内容；`inspect` 仅输出固定标识的控件元信息，不输出任意标签、正文或路径；控件的选中状态不可读时显示为 `null`。模式判断同时检查 Chat 与 Task 控件，不能明确确认时停止。

`observe` 的身份结论依赖宿主协议：每项任务使用独立高熵 capability 构造不同的完整 prompt，且同一任务不得再次提交同一 prompt；工具本身不验证跨会话正文唯一性。手工复制正文到其他会话不在该保证范围。只读检查：要求同一私有提示词和准备回执，以及该回执的 `submission_observed` 发送标记；观察器即使在侧栏展开时，也先按角色定位唯一包含输入框的主内容，跳过侧栏列表和历史行的定位遍历，再在主内容中核对唯一用户消息的完整正文与摘要，并要求工具栏明确显示“已完成”，或核验对应任务的唯一失败操作对及无新请求证据。成功返回 `task_stopped_verified`、`task_stopped_verified: true` 和 `identity_verified: true`，包含 `identity_basis: host_unique_capability_prompt`，是以宿主协议为前提、针对当前可见原生会话的停止证据；失败回合返回 `failure_observed: true`，不能当作业务完成，不证明 MCP 事件已接收、成果已验收或其他会话无任务。任一结构、正文或完成状态不可核验时失败，不输出提示词正文或凭据。请确保每项任务提示词唯一；相同正文在不同会话不能仅凭该观察区分。

`inspect-approval --receipt FILE --prompt-file FILE --output NEW_PRIVATE_FILE [--attestation-file FILE --attestation-sha256 HASH]` 只读取当前任务相关确认卡，详情仅写入调用者私有 0700 目录中新建的 0600 文件，输出只含状态和摘要。无 attestation 的候选结果仅为 `pending_unverified` 诊断，不可据此批准；`no_pending` 只表示未发现已识别的允许控件，不证明不存在未知确认卡。正式 v2 使用随机安装工具名称和现场观察标题的私有证明，逐项重验证明及文件 guard；这是可信安装映射，不表示从卡片直接观察到服务器来源。仅支持完整可见范围、至多 16 KiB 详情及 8 KiB 正文的已验证格式，未知或歧义一律拒绝。

`approve --receipt FILE --prompt-file FILE --approval-file FILE --attestation-file FILE --attestation-sha256 HASH` 仅供核心在任务授权和文件预检通过后调用；它复核短期授权、用户消息、同一卡片及 guard，先持久保留一次尝试，再仅按一次匹配的允许按钮。结果未知不得重按；成功只证明按键调用成功，不能证明写入或任务完成。`cancel-approval --receipt FILE --prompt-file FILE` 仅取消与当前任务绑定的唯一确认卡，也使用持久单次尝试；取消不证明任务已停止。私有快照可能包含 capability 和写入正文，必须留在宿主私有目录且不可放入日志或公共结果。实际随机工具标题、证明和自动批准闭环仍待现场验证。

`inspect-unsent --task-id ID --prompt-file PRIVATE_PROMPT` 为宿主恢复未进入发送的任务提供只读证据，不需要准备回执，也不会发送或改写草稿。它先核验 0700 私有目录中 0600 prompt 的授权头与精确 task ID，再对同一窗口做两次新 Task 结构，或明确选中 Chat 且空草稿时的新 Chat 结构、无历史/附件、无 Stop 和草稿检查；两次模式及输入框必须一致。空草稿返回 `unsent_context_empty`；仅在 Task 模式下完整等于本任务 prompt 的草稿才返回 `unsent_task_draft_present`，仍需后续清理；非空 Chat 草稿一律拒绝；无关草稿或无法核验的状态保持阻塞。成功结果仅包含本任务 prompt 的摘要与字节数，不输出正文或 capability；失败不输出草稿正文、摘要或长度。此检查本身不证明任务从未进入发送，宿主必须独立核验持久准入证据。
