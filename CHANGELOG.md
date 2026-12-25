# Changelog

All notable changes to futileviewer (formerly ForensicDB Viewer) are documented in this file.

## [0.4.0] - 2026-12-24

### 变更与重命名（Changed / Removed）

- **品牌与工程全面更名为 `futileviewer`**：桌面端二进制更名为 `futileviewer`，CLI 二进制更名为 `futileviewer-cli`，工作区 crate 前缀统一为 `futileviewer-*`，插件 SDK 更名为 `plugins/_sdk/futileviewer_host.py`，MCP Server 名改为 `futileviewer`，环境变量改为 `FUTILEVIEWER_SQLCIPHER_KEY`，SQLite 过滤 UDF 改为 `futileviewer_*`；不保留旧名称兼容别名。
- **移除旧版 Electron 兼容端**：删除 `desktop/` 与 `core/crates/napi-bridge/`，并清理 CI/Release 流水线与文档中的 Electron/napi 构建步骤，主仓完全收敛为纯 Rust `egui` 桌面端 + Rust Core + `futileviewer-cli`。

### 新增（Added）

- **Protobuf 描述符 `.binpb` 导入 GUI**：`desktop-egui` 右侧检视器接入 `FileDescriptorSet` 选择器、消息类型下拉框与「按描述符解码」入口。
- **通用时间线增强**：支持来源色板与别名展示、按日范围滑块缩放、带 UTF-8 BOM 与公式注入中和的 CSV/JSONL 导出，以及无头 `egui` UI 回归测试。
- **命令面板、快捷键与本地历史记录**：新增 `Ctrl+K` 命令面板、`Ctrl+O`/`Ctrl+F` 快捷键、最近打开文件列表与插件运行历史（仅存本地 `eframe::Storage`）。
- **跨表 / 主库 vs WAL 差异对比（Diff 视图）**：新增 `diff_view.rs` 并排字段高亮对比（支持同库两表按对齐键对比及主库现存行 vs WAL 旧帧/Freeblock 恢复记录对比）。
- **BLOB 解码链扩展**：接入纯 Rust permissive `brotli-decompressor`（`br`）保守解压检测，并新增 Hex（前置避免被 Base64 误吞）、URL 百分号解码与 Unicode 转义（含 UTF-16 代理对）预览节点。
- **结构化插件运行时状态与 Windows NTFS ADS 防护**：`PluginRuntimeInfo` 新增 `PluginRuntimeStatus` 枚举（`available` / `skipped_integrity_failed` / `path_invalid` / `unavailable`）；`resolve_command_path` 新增 Windows NTFS 备用数据流（`:`）拦截并补充 8.3 短名边界说明。
- **MCP 超长行处理策略**：`futileviewer-cli mcp` 新增 `--on-overlong-line <disconnect|skip>`（默认 fail-closed `disconnect`），并修复 `read_line_bounded` 流式排空吞掉下一条请求字节的缺陷。
- **公开文档**：新增 `docs/mcp-guide.md` 与 `docs/plugin-security.md` 并纳入 Git 跟踪。

### 安全与正确性加固（Security & Correctness Hardening）

- **导出全源守卫与原子写（`K-01`）**：所有导出路径统一经由 `export_guarded_text` 执行全源检查并原子落盘，避免原始证据被覆盖或产生半写文件。
- **描述符读取与代际隔离（`K-05`、`K-06`）**：描述符与数据读取增加长度上界并异步执行，以代际标识隔离过期读取结果，避免界面切换或状态更新后回填陈旧数据。
- **Diff 视图可靠性（`K-02`、`K-03`、`K-04`）**：跨表 / 主库 vs WAL 对比改为完整类型化比较，保留重复键对应行，并强化 Diff 请求失效与记录身份绑定。
- **MCP 排空策略与协议文档（`K-07`）**：超长行处理采用显式排空策略（默认 fail-closed `disconnect` 不排空 / `skip` 流式排空），并补齐 MCP 协议与使用说明文档。
- **插件运行时与路径防护（`K-11`）**：插件运行时状态结构化输出，Windows 下拦截 NTFS 备用数据流（ADS）路径，并对齐 `docs/plugin-security.md` 固定/未固定内联执行校验边界说明。
- **时间线加载与排序（`K-08`、`K-09`）**：时间线支持异步有界加载、导出预算与缓存筛选，并按 RFC-3339 规范跨时区排序。
- **插件历史脱敏（`K-10`）**：本地插件运行历史排除敏感参数，不落盘记录凭据类字段。
- **模态切换清理（`K-12`）**：集中所有模态切换与快捷键入口，离开字节搜索时清理残留搜索与拖拽状态。
- **许可证随包发布（`K-13`）**：仓库与发布产物随包附带 `LICENSE-MIT`、`LICENSE-APACHE` 与 `NOTICE`。

## [0.3.5] - 2026-12-21

基于 `v0.3.4` 完成 `N-48` ~ `N-63` 复审加固，并提前落地原 `v0.4.0` / `v0.5.0` 中不依赖外部样本的核心纯 Rust 能力，经追加报告（十七）全面深度审计无阻塞性问题（功能与修复提交 `ba5fea2`）：

### 复审追加十六修复（2026-12-21：`N-63`）

- **N-63（P3 · 统一命令规范化并封堵 `helpers_only` 尾随空格/点别名绕过）**：`plugin-host/src/rpc.rs` 的 `is_known_interpreter` 去除首尾空白及尾随点，`resolve_command_path` 新增 `has_noncanonical_command_alias` 拒绝前导/尾随空格与路径段尾随点别名（`bin\node.exe.` / `bin\node.exe ` / `node.exe ` 等）；`helpers_only` 分支统一先解析并校验 canonical 命令路径（缺失命令改为返回 `MissingEntry` 而非 `Verified`），并向 `spawn` 返回绑定的 `VerifiedSpawnTarget`；`spawn` 未 pin 分支亦统一走 `resolve_command_path`。`desktop-egui/src/modals.rs` 将跳过探测判断收紧为 `starts_with("skipped runtime probe:")`。补充 `N-63` 尾随空格/点别名与缺失命令断言。

### 复审追加十五修复（2026-12-21：`N-61` ~ `N-62`）

- **N-61 / N-62（P3 · 彻底移除插件发现阶段自动执行 `--version` 子进程）**：`plugin-host/src/rpc.rs` 的 `probe_plugin_runtime_with_integrity` 改为纯路径解析（不创建任何子进程、读线程或管道，`version` 恒为 `None`），从根源消除读线程/句柄泄漏、孤儿后代进程、宿主输出管道 EOF 阻塞与多插件串行超时叠加；同时在 `helpers_only` 模式下仍强制拒绝裸解释器阴影与未 pin 的目录内解释器。`desktop-egui/src/modals.rs` 对完整性校验未通过跳过探测的场景改显黄色「⊘ 已跳过运行时探测（校验未通过）」。补充纯路径解析与 `helpers_only` 未 pin 拒绝单测。

### 复审追加十四修复（2026-12-21：`N-59` ~ `N-60`）

- **N-59（P2 · 禁止 `plugin-list`/发现阶段自动执行绝对路径解释器）**：`plugin-host/src/rpc.rs` 的 `probe_plugin_runtime_with_integrity` 仅允许对**裸命令名**且经系统 `PATH` 解析、不在插件目录内的解释器自动执行 `--version`；对未 pin 或已 pin 的绝对路径、相对路径及目录内可执行文件一律仅返回解析路径与 `version: None`；补充根外绝对路径 `python.exe` 不执行 `--version` 单测。
- **N-60（P3 · 探测总超时覆盖 stdout/stderr 读取与 UI 超时告警）**：`run_probe_command_with_timeout` 改为通过独立读线程（按首行/`MAX_PROBE_OUTPUT_BYTES` 终止）与共享 `deadline` 的 `recv_timeout` 等待 stdout/stderr，防止包装器退出后后代进程继续持有管道导致阻塞；`desktop-egui/src/modals.rs` 在 `available: true` 但存在探测 `error` 时改为黄色告警「运行时探测异常」并展示错误 tooltip；补充后代持管包装器超时单测。

### 复审追加十三修复（2026-12-21：`N-57` ~ `N-58`）

- **N-57（P1 · 阻止 `plugin-list`/发现阶段执行哈希不匹配的插件内解释器）**：`plugin-host/src/rpc.rs` 新增 `probe_plugin_runtime_with_integrity`，`inspect_plugins` 与 `probe_plugin_runtime` 均在完整性为 `Mismatch`/`MissingEntry` 时跳过探测并返回 `available: false`；同时插件目录内任何可执行文件（即使已 pin）在列表/发现阶段一律不执行 `--version`，彻底消除检查阶段副作用；补充篡改捆绑解释器跳过探测单测。
- **N-58（P3 · 系统解释器 `--version` 探测增加 2s 超时与 kill/reap）**：`plugin-host/src/rpc.rs` 新增 `run_probe_command_with_timeout`（`RUNTIME_PROBE_TIMEOUT = 2s`，`MAX_PROBE_OUTPUT_BYTES = 4096`），超时主动终止并回收子进程，防止挂起解释器阻塞 `plugin-list` 与桌面后台插件发现线程；补充挂起探测超时单测。
- **低优先级边界顺手补齐**：`desktop-egui/src/timeline.rs` 的 `looks_like_event` 补充 `raw_ts` / `rowid` 字段。

### 复审追加十二修复（2026-12-21：`N-54` ~ `N-56`）

- **N-54（P1 · 阻止插件根目录同名假解释器劫持）**：`plugin-host/src/rpc.rs` 新增 `find_interpreter_shadow_in_root` 与 `has_pinned_hash_for_canon_path`，重写 `resolve_command_path`：单段解释器名严禁解析到 `manifest.root_dir`，且发现插件根目录存在同名文件（含 Windows `.exe`/`.cmd`/`.bat`/`.com` 与无扩展名变体）立即拒绝校验、探测与启动（含未配置 `sha256` 的插件）；`find_command_on_path` 跳过空/`.` 项；位于插件目录内的解释器必须显式固定在 `manifest.files_sha256` 中。补充假 `python.exe`/无扩展名 `python` 阴影与未 pin 捆绑解释器单测。
- **N-55（P3 · 相对路径命令按插件根目录解析与解释器列表扩展）**：`resolve_command_path` 对含分隔符的相对命令（如 `bin/python.exe`）按 `manifest.root_dir` 解析并防目录逃逸，`probe_plugin_runtime` 复用同一解析器（且不对未 pin 的目录内解释器执行 `--version`）；扩展 `is_known_interpreter` 覆盖 `ruby`/`perl`/`sh`/`bash`/`cmd`/`pwsh`/`powershell`/`php`/`lua`/`tclsh` 并拒绝 `/c`/`/k`/`-Command`/`-EncodedCommand`/`-enc`/`-r` 等内联执行参数。补充 `bin/python.exe` 探测与 pin 通过单测。
- **N-56（P3 · 单行 JSONL 时间线与 UTF-8 BOM 兼容）**：`desktop-egui/src/timeline.rs` `parse_timeline_text` 剥离前置 UTF-8 BOM，并将含时间线字段的单个 JSON 对象按单元素事件数组解析；补充单行/带换行/带 BOM JSONL 与无关 JSON 对象单测。

### 复审追加十一修复（2026-12-21：`N-50` ~ `N-53`）

- **N-50（Timeline 时间戳 UTF-8 切片 panic 与 `.jsonl` 过滤不一致）**：`desktop-egui/src/timeline.rs` 重写 `extract_day_bucket`（先校验前 10 字节均为 ASCII 数字/连字符再 `get(..10)`）并新增 `format_short_day`（避免对 `"未知日期"` 等多字节文本执行 `&day[5..10]`），同时新增 `parse_timeline_text` 真实支持单个 JSON 与逐行 JSONL 文件；补充多字节/缺失时间戳与 JSONL 解析单测。
- **N-51（插件完整性校验绑定实际执行目标与辅助文件）**：`plugin-host/src/rpc.rs` 新增 `verify_plugin_integrity_with_target`、`is_known_interpreter`、`locate_interpreter_script_arg` 与可选 `manifest.files_sha256`；解释型插件强制校验实际脚本参数与 `manifest.entry` 解析为同一 canonical 路径（并拒绝 `-c`/`-m`/`-e`/`--eval` 等内联执行），编译型插件校验实际解析到的可执行文件；`JsonRpcPluginClient::spawn` 直接执行校验后的 canonical 路径/参数消除 TOCTOU；`PluginIntegrityStatus::Verified` 新增 `scope` 字段（`entry_only` / `entry_and_helpers` / `helpers_only`），插件弹窗明确提示是否包含导入模块；补充 `entry != evil.py`、内联 `-c` 与辅助文件篡改/逃逸单测。
- **N-52（MCP `decode_blob` 严格参数校验、行上限与错误类别保留）**：`cli/src/mcp.rs` 将 `descriptor_path`/`message` 改为完整 `match session_string_strict(...)` 拒绝非法类型/空路径/仅传 `message` 的静默回退；新增 `read_line_bounded`（`MAX_MCP_LINE_BYTES = 32 MiB`）防止超长行放大内存；`forward_to_session` 直接保留原始 `ServiceError` 文案类别不再统一误包为 `InvalidArgument`；补充单测。
- **N-53（Timeline 跳转校验事件 `source` 与当前源）**：`desktop-egui/src/timeline.rs` 新增 `resolve_event_source`（按 `SourceId` / 规范化路径 / 唯一文件名匹配已打开源），仅在 `Active` 匹配时启用 `Hex`/`跳转表`，`OtherOpen` 改为显式 `切至来源` 按钮，`Unmatched`/`Ambiguous` 禁用跳转并提示原因，防止多来源时间线跨源误跳；补充多来源与重名歧义单测。

### 提前落地路线图功能（并入 `0.3.5`）

- **BLOB 递归解码链扩展（原 `v0.4.0`）**：`core/crates/format-protobuf/src/extra_decoders.rs` 新增纯 Rust 有界解码：`zstd`（`ruzstd`；补充真实 `.zst` 压缩帧端到端单测）、`lz4` 帧（`lz4_flex`）、`bplist00` 递归展开与 **`NSKeyedArchiver`** `$objects`/`CF$UID` 引用解析（含循环/越界/预算保护）、严格全消费 `CBOR` 与 `MessagePack` 容器解码；`core-app::decode_blob` 优先为 `NSKeyedArchiver` 走引用展开路径。
- **`.binpb` / `FileDescriptorSet` 描述符导入（源自 `v0.4.0`）**：`format-protobuf` 接入纯 Rust `prost-reflect`（无需 `protoc`），提供 `list_descriptor_messages` 与 `decode_protobuf_with_descriptor`；`core-app` 暴露 `list_protobuf_descriptor_messages` / `decode_blob_with_descriptor`；CLI `fdbv decode-blob` 新增 `--descriptor` / `--message`；MCP `decode_blob` 同步支持 `descriptor_path` / `message`。
- **本地只读 MCP Server（源自 `v0.5.0`）**：`core/crates/cli/src/mcp.rs` 新增 `fdbv mcp`（stdio 换行分隔 JSON-RPC 2.0，`protocolVersion: "2024-11-05"`），复用 `CoreService` 与严格参数校验暴露 15 个只读取证工具（支持全局 `--fast-close`）。
- **插件清单完整性校验与本机运行时检测（源自 `v0.5.0`）**：`plugin-host` 为 `PluginManifest` 增加可选 `sha256`/`entry`/`files_sha256` 字段，新增 `verify_plugin_integrity`（防目录逃逸、绑定实际执行路径、`spawn` 校验失败拒启）、`probe_plugin_runtime` 与 `inspect_plugins`；`core-app` 暴露 `inspect_plugins`；`fdbv plugin-list` 输出完整性与运行时状态；`desktop-egui` 插件弹窗展示状态徽标。
- **通用取证时间线视图（源自 `v0.4.0`）**：`desktop-egui/src/timeline.rs` 新增 `ModalKind::Timeline`（「时间线」顶栏按钮与插件弹窗「在时间线中打开」入口），支持导入 `app_timeline` 插件输出或 JSON/JSONL 文件、可点击按日柱状分布图、关键词/来源/类别筛选、复制摘要以及按来源安全回跳原表或 Hex 偏移。
- **历史小债清理**：`core/crates/export` 在文件原子落盘后流式实算并回填 `ExportResult.sha256`（即导出产物自身 SHA-256，与 CSV `# meta` 中的原始证据 SHA-256 语义区分；附单测校验）；`cli/src/main.rs` 新增 `apply_regex_ignore_case` 避免重复嵌套 `(?i:`。

### 复审追加十修复（2026-12-21：`N-49`）

- **N-49（`session_tree` 的 `dataset` 严格类型校验）**：`cli/src/main.rs` 将 `session_tree` 中可选 `dataset`/`dataset_id` 改为 `session_string_strict`（仅缺省或 `null` 回退首数据集），非字符串类型返回 `InvalidArgument`；并入 `n48_session_rejects_invalid_numeric_and_blob_id_types` 断言。

### 复审追加九修复（2026-12-21：`N-48`）

- **N-48（补齐剩余 session 可选参数严格类型校验）**：`cli/src/main.rs` 新增 `session_i64_strict` 与 `value_u64_strict`（移除宽容 `session_u64`），并将 `hex`（`offset`/`len`）、`locate_offset`（`offset`）、`locate_row`（`dataset`/`rowid`）、`recover_deleted`（`max_results` 并校验 `usize::try_from`）、`sql`（`sql`）、`search` 正则模式（`max_match_len`）、`decode_blob`（`blob_id`，避免类型错误回退 main）与 `read_log_window`（`offset`）统一迁移至严格校验助手。新增 `n48_session_rejects_invalid_numeric_and_blob_id_types` 单测。

### 复审追加八修复（2026-12-21：`N-47`）

- **N-47（session 布尔/字符串/数值/编码等可选参数严格类型校验）**：`cli/src/main.rs` 新增 `session_bool_strict`、`session_string_strict`、`session_u64_strict` 与 `value_bool_strict`，并将 `parse_encodings_value` 改为 `Result<Vec<String>, ServiceError>`；接入 `open`、`open_sqlcipher`、`close`（校验失败前不从 `opened` 移除源）、`export`、`info`、`search` 简写、`search_log`、`read_log_window` 与 `extract_strings`，仅缺省或 `null` 视为未提供，避免 `ignore_case: "true"`、`is_regex: "true"`、`encodings: ["utf-8", 123]` 等被静默忽略。新增 `n47_session_rejects_invalid_bool_string_u64_and_encodings_types` 单测。

### 复审追加七修复（2026-12-20：`N-44` ~ `N-46`）

- **N-44（弹窗外框尺寸与名义矩形严格对齐，修复垂直边/角缩放失效）**：`desktop-egui/src/modals.rs` 新增 `show_fixed_modal_shell`：在 egui 0.38.1 `Window` 内部固定容器大小并用 `allocate_space` + 裁剪子 `Ui`（`new_child`）隔离 body（表单类弹窗加受限 `ScrollArea::vertical().auto_shrink([false, false])`），确保无论短内容/高内容/滚动内容，实际 `Window` 矩形均严格等于 `modal_rects` 中的目标矩形；Esc 提前返回同步清理 `modal_resize_drag`。新增 egui 无头回归测试 `n44_fixed_modal_shell_matches_target_rect_for_short_tall_and_scroll_content`。
- **N-45（CLI `--fast-close` 透传至 session `quit`/EOF 与默认 `close`）**：`cli/src/main.rs` 将 `cli.fast_close` 传入 `run_jsonl_session` / `run_jsonl_session_stream` 与 `process_session_line`，`quit`/EOF 退出清理与未显式指定 `fast`/`verify_on_close` 的 `close` 均遵循该标志（完整校验路径向 `stderr` 输出提示）。新增 `n45_session_fast_close_applies_to_quit_eof_and_default_close` 单测。
- **N-46（session `filter`/`cursor` 严格类型校验）**：`cli/src/main.rs` 将 `parse_session_filter` 改为 `Result<Option<String>, ServiceError>` 并新增 `parse_session_cursor`，拒绝非字符串/非数组、含非字符串元素的 `filter` 以及非字符串/空字符串 `cursor`（仅缺省或 `null` 视为未提供），防止畸形 `filter` 被静默忽略而导出未过滤全集。新增 `n46_session_rejects_invalid_filter_and_cursor_types` 单测。

### 复审追加六修复（2026-12-20：`N-38` ~ `N-43`）

- **N-38（单列被覆盖 Freeblock 8B 数值类型歧义标注）**：`format-sqlite/src/recovery.rs` 在无列声明类型信息时将非文本 8 字节载荷格式化为 `0x{hex} (possible REAL {value}; header overwritten)`（原始 hex 置前并显式标注歧义，不再把 `INTEGER 2^62` / `BLOB` 断言为浮点 `2`）；补充单测。
- **N-39（CLI / session 快速关闭选项与退出校验提示）**：`cli/src/main.rs` 新增全局 `--fast-close`（别名 `--no-verify-on-close`），session `close` 支持 `fast: true` / `verify_on_close: false`；非 JSON 模式或 `--progress` 下退出执行完整校验前向 `stderr` 输出提示。
- **N-40（弹窗四边/四角独立缩放基础逻辑）**：`desktop-egui/src/{state,modals}.rs` 替换 `pivot + current_pos` 方案为 `modal_rects` + `.fixed_pos/.fixed_size/.resizable(false)/.movable(false)` + 自绘 8 向边缘/角落拖拽缩放，对侧边缘严格锚定（实际窗口尺寸对齐问题已在上方 `N-44` 修复）；新增 `n40_modal_resize_anchors_opposite_edge_on_all_four_sides` 单测。
- **N-41（CI 双平台修复与 Release Windows 门禁）**：
  - `.github/workflows/ci.yml` 与 `release.yml` 将 `EmbarkStudios/cargo-deny-action` 升级至 `v2.1.5`（`bb119f768ea239e765aeaef5769558d4f21213aa`），修复 Ubuntu `cargo-deny` 无法解析 `CVSS:4.0`（`RUSTSEC-2026-0024`）的问题。
  - `core-app/src/lib.rs` 将 `v3_05_plugin_host_sqlite_query_slow_sql_is_interrupted_by_deadline` 的 RPC 超时放宽至 `3000ms`（总耗时断言 `< 8s`），避免 Windows CI Python 进程启动耗时抢占内层 `host.sqlite.query` 超时。
  - `.github/workflows/release.yml` 新增 `verify-windows` job 并纳入 `build-windows` 的 `needs` 门禁。
- **N-42（文档与注释一致性）**：同步 `AGENTS.md` 当前阶段至 `v0.3.4`；修正 `CHANGELOG.md` 中 `N-01` 已提交/打标签状态、`README.md` 标题描述与 `recovery.rs` 单列恢复边界注释。
- **N-43（消除 `InvalidArgument` 重复前缀）**：`cli/src/main.rs` 新增 `append_invalid_arg_hint` 直接向内部 message 追加提示，不再产生 `invalid argument: invalid argument:`。

## [0.3.4] - 2026-12-20

基于 2026-12-19 ~ 2026-12-20 多轮复审审计汇总（`N-01` ~ `N-37`）完成纯 Rust `egui` 桌面端重构加固、恢复引擎增强、流式分页与 CLI 导出可靠性改进，版本号升级为 `0.3.4`（注：`N-35`~`N-37` 的追加残余已于上方 `[Unreleased]` 的 `N-38`~`N-43` 跟进修复）：

### 修复（Fixed）

- **N-01（交付 / 版本控制准备）**：在 `.gitignore` 中忽略 `spikes/*/Cargo.lock`；根 `Cargo.lock`、`core/crates/napi-bridge/Cargo.lock` 及新增源码（`core/crates/desktop-egui/`、`core/crates/format-text/src/recycle_bin.rs`、`desktop/src/components/{AliasDrawer,ErrorBoundary,LogSearchBar}.tsx`、`rust-toolchain.toml`）均已于 `e0a9ca2` 纳入版本控制并打标签 `v0.3.4`。
- **N-02（零拷贝 WAL-only 表映射）**：
  - `format-sqlite` 新增 `build_page_table_map_with_pk`，在存在 committed WAL overlay 时直接叠加解析页 1 `sqlite_master`（支持 `0x0d` / `0x05` 页及受限溢出链）及 `CREATE TABLE` 列名与单列 `INTEGER PRIMARY KEY` 信息，避免零拷贝 `MainOnly` 模式下 WAL-only 表丢失表名与列名。
  - `core-app` 将 `build_page_table_map_with_pk` 接入恢复扫描。
  - `desktop-egui` 侧栏在零拷贝模式（`working_copy_dir.is_none()`）下禁用「主库+WAL / 仅主库」切换按钮，并显示「零拷贝不重放 WAL，仅主库视图」提示。
- **N-03（主库 Freeblock 删除行结构化雕刻）**：
  - `format-sqlite/src/recovery.rs` 对已映射用户表页的 `Freeblock`（`fb + 4 .. fb_end`）增加严格边界校验的完整 cell 解析与 4 字节头覆盖雕刻（要求列数/长度精确匹配、有效 UTF-8 文本与非平凡字段；丢失前缀列标记 `<overwritten>`、`rowid = -1`），产出 `region_kind = "Freeblock"` 的 `RecoveredRecord`；`FreelistTrunk` / `FreelistLeaf` 仍保持文本片段。
  - `desktop-egui` PageExplorer「结构化记录」页签补充覆盖范围说明。
- **N-04（文本/日志流式分页，消除静默截断）**：
  - `format-text` 新增 `TextLineIndex`、`build_text_line_index`、`read_text_line_page`、`scan_text_lines_streaming`（稀疏行偏移索引，默认步长 1024），替代原先 32 MiB / 200,000 行内存全量载入。
  - 单行超过 `256 KiB` 时追加 `[已截断，单行超过 256 KiB]` 显式标记。
  - `core-app` 新增 `Backend::TextStream` 承接 `xml` / `text_log`，`datasets`、`rows`（升序 / `line_no:desc` / 过滤 / 排序）与导出均走流式路径；`Backend::Text` 保留给 `recycle_bin_i`。
  - `desktop-egui` 表格分页栏展示真实 `total_estimate`，并在表格与检视器中对单行超长截断标记进行警示提示。
- **N-05（墓碑定向恢复，移除 token 服务端过滤误伤）**：
  - `format-sqlite` 新增 `recover_deleted_report_targeted`，在预算计数前按 `target_table`（忽略大小写）与 `target_rowid` 定向过滤。
  - `core-app` 暴露 `CoreService::recover_deleted_report_targeted` 并接入 `closing_cancel`；同时补齐 `recover_deleted` 取消传播（C-05 残余）。
  - `desktop-egui` 的 `run_tombstone_restore` 改为在已知 `table` / `entity_pk` 时调用定向恢复且不再传 token 作为服务端过滤词；token 仅用于展示与回退候选排序。
- **N-06（过滤 WAL 旧帧 `sqlite_master` 噪声）**：
  - `parse_leaf_table_page_records` 在提供 `table_map` 时跳过未映射页，并跳过未显式映射的页 1（`sqlite_master`），避免产出 `table_name = null` / `col_0..col_N` 伪记录。
- **N-07(B)（退出时不阻塞重哈希原件）**：
  - `core-app` 新增 `close_fast_on_exit` / `close_source_without_rehash`（限时 drain 500 ms，记录 `close_fast_skip_rehash`，调用既有 `EvidenceManager::close_evidence_fast` 取消后台哈希、释放锁并清理工作副本）。
  - `desktop-egui` 退出流程改为调用 `close_fast_on_exit`；手动单源关闭仍保留完整 SHA-256 校验。
- **N-08（CLI / session `read-log-window` 有界回扫）**：
  - `cli/src/main.rs` 改为调用 `CoreService::read_log_context`，新增可选 `--line-no`（session 接受 `line_no` / `line_no_hint`，默认 `1`），移除从文件头全量计行的 `O(offset)` 回扫辅助函数。
- **N-09（普通长行命中居中预览）**：
  - `search_text_log_with_cancels` 中 `head_match` 改为 `regex.find` + `preview_around_match`，确保 `<= 256 KiB` 长行中段或末尾命中在预览中可见。
- **N-10（legacy 前端 TS 类型同步）**：
  - `desktop/src/types.ts` 为 `LogSearchResult` 补充 `truncated_lines?: number`（兼容 `api.ts` demo 对象与 Rust `#[serde(default)]`）、为 `ExtractedString` 补充 `truncated?: boolean`。
  - `desktop/src/components/LogSearchBar.tsx` 展示超长截断行数警示。
- **N-11（egui 状态机与细节 1–11）**：
  1. `LoadedSourceMeta` 增加 `req_id`（`source_meta_req_id`），并在同源 `ViewModeChanged` 重载时保留有效数据集选择。
  2. 过滤输入变化立即递增 `filter_validate_req_id` 并清空 `filter_validation`。
  3. `decode_blob_target` / `load_page_detail` 立即清空旧解码节点与旧页详情。
  4. `PluginsDiscovered` 按插件 ID 保持或清空选中项，避免索引漂移。
  5. `ByteSearchStarted` 失败时清理 `active_search_target`；`ByteSearchPolled` 分页错误改为通过 toast 暴露并停止轮询。
  6. `LoadedSourceMeta` / `Verified` 插入缓存前检查源仍存在于 `self.sources`。
  7. 从 ByteSearch 切换至其他模态或关闭时取消后台字节搜索。
  8. 壁纸加载失败不再永久锁定同一 key，支持重试 / 重新探测壁纸。
  9. `extract_strings` 改为从当前 `hex_offset` 开始扫描、清空旧结果，并在 Hex 面板标明扫描范围。
  10. 缓存 `timestamp_epochs` 消除检视器逐帧分配；`展开全文` 内联上限 65,536 字符并提供「复制完整值」。
  11. 零拷贝视图切换禁用与说明（同 N-02）。
- **N-12（CI 与工具链固定）**：
  - `.github/workflows/ci.yml` 全部 Actions 按 `release.yml` 相同 commit SHA 固定，Rust 工具链固定 `1.99.1`，并在 `desktop-egui` job 加入 `cargo clippy -p forensic-db-desktop-egui --all-targets -- -D warnings`。
  - 新增 `rust-toolchain.toml` 固定 `channel = "1.99.1"` 与 `components = ["rustfmt", "clippy"]`。

### 复审追加修复（2026-12-19 追加轮：`N-13` ~ `N-19` + Sky Glass UI 与交互重做）

- **Sky Glass 视觉与壁纸对齐（`desktop-egui`）**：
  - 按 `desktop/src/theme.css` / `theme.ts` 统一默认配色 tokens：`panel_opacity = 0.28`、`wallpaper_tint = 0.12`、新增 `wallpaper_blur`（默认 `1.5 px`，后台线程使用 `image::DynamicImage::blur` 缩放后模糊）；主题持久化键升级为 `fdbv.egui.theme.v2`。
  - 所有工具栏 / 导航 / 分页 / 标签按钮改为无边框冰透浅蓝样式（移除灰蒙边框）；弹窗改用高不透明度亮白磨砂底色 + 冷色外阴影，避免阴影透过半透明底色发灰。
  - 侧栏数据集列表改为单行裁剪 + 左强调条 + 悬停完整表名 tooltip，消除长表名按字符换行。
  - `PageExplorer` 页列表重构为对齐表格布局（页号 / 文件偏移 / 页类型 / Cell 数 / 空闲字节 / 备注 / 操作），恢复记录与页详情 Hex 均支持选中与一键复制。
  - 本地同步时一并拷贝 `local-bg.jpg` 至 `forensic-db-viewer.exe` 同目录，确保默认 Sky Glass 壁纸生效。
- **表格整格点击与复制交互（`table_view.rs` / `inspector.rs`）**：
  - 单元格改为整格铺满的 `allocate_rect` 交互区（移除仅文字宽度的圆角灰框），增加斑马纹、整行/整格高亮及活动格内嵌强调边框。
  - 新增单元格右键菜单：`复制单元格值`、`复制整行 (TSV)`、`复制整行 (JSON)`、`按此值筛选 (==)`、`定位物理偏移`；支持 `Ctrl+C` 快捷键复制当前单元格/整行。
  - 检视器所有字段值及墓碑恢复记录均改为可选中复制并带「复制」按钮。
- **N-13（合并 Freeblock 多记录雕刻 / `UnallocatedGap` / `REAL`）**：
  - `format-sqlite/src/recovery.rs` 替换为多记录雕刻器，支持真实 SQLite 相邻合并 freeblock（含真实完整尾部 cell 与各被合并 cell 头的 4B 过期链头），严格拒绝含 NUL / 非法控制字符的跨行拼接伪记录；支持 `UnallocatedGap` 结构化雕刻与非零有限 `REAL`（serial 7）判定。
  - 墓碑定向恢复与 UI 新增「同表 Freeblock 删除候选（`rowid` 被空闲块头覆盖）」分区，避免与精确匹配混淆；移除定向模式下误导性的「服务端过滤词」文案。
- **N-14（零拷贝 WAL-only 表级 `PRIMARY KEY`）**：
  - `parse_create_table_schema` 支持表级 `PRIMARY KEY (col)` 与 `CONSTRAINT ... PRIMARY KEY (col)` 单列非 `DESC` `INTEGER`（非 `WITHOUT ROWID`）解析为 rowid 别名，消除与工作副本模式的 `NULL` / rowid 差分。
- **N-15（TextStream 排序缓存 / 预算与单遍流式导出）**：
  - `core-app` 为全量物化增加 `64 MiB` / `500_000` 行上限保护并新增单条有界 `TextStreamCache`（关源时清理），避免按内容排序分页时每页重复全量读取排序。
  - 针对按行号序的 `TextStream` 导出改为单遍后台流式扫描写入，不再逐页 `fetch`。
- **N-16（CLI / session `read-log-window` 可选 `--line-no`）**：
  - `--line-no` 改为 `Option<u64>`；未指定时 `<= 8 MiB` 文件自动计算真实 1-based 行号，大文件回退为 `1` 并在 stderr 输出显式说明。
- **N-17（字节搜索拉取失败取消后台 worker）**：
  - `ByteSearchPolled` 的状态/命中错误分支在清状态前调用 `cancel_search`。
- **N-18（大文本 UI 帧性能）**：
  - `format_cell_short` 增加 `len <= 140` 快速路径与单次 `char_indices` 截断；`cell_contains_truncated_line_marker` 改为尾部 `ends_with` 检查；检视器缓存 `(char_count, preview)` 避免每帧重扫 MB 级文本。
- **N-19（退出关闭总预算封顶）**：
  - `close_all_sources_on_exit` 增加总退出 drain 预算（1.2s，单源上限 400ms），避免多源叠加阻塞。

### 复审追加二修复（2026-12-19 追加二轮：`N-20` ~ `N-26`）

- **N-20（CLI / session / egui 导出哈希就绪门禁）**：
  - CLI 独立 `export` 在查询/导出前自动 `wait_hash`；JSONL session 新增 `info`（默认等待哈希，支持 `wait_hash: false`）与 `wait_hash` 命令；`session export` 支持 `wait_hash`（默认 `true`）。
  - `desktop-egui` 导出按钮按 `HashState::Ready` 门禁（未就绪显示「导出 (校验中…)」），并在 `LoadedSourceMeta` 发现 `Pending/Computing` 时自动派发单次后台 `wait_hash` → `BgResult::HashReady`（同时修正 `hash_states` 键类型为 `&sid.0`）。
- **N-21（恢复引擎加固与 `UnallocatedGap` 墓碑候选）**：
  - `record_matches_target` 与 egui `partition_tombstone_records` 均纳入同表 `UnallocatedGap` 的 `rowid == -1` 记录并准确标注。
  - `find_intact_trailing_chain` 改用 `start -> candidates` 索引，增加候选数上限 `4096`、DP 操作上限 `16384`，并将 `cancel` 贯穿页内雕刻循环。
  - 恢复页签说明补齐 `UnallocatedGap`；页详情 Hex 预览补「复制 Hex」按钮（与文档对齐）；注明单列被覆盖 freeblock 因类型头丢失仅保留文本片段。
- **N-22（右键「按此值筛选 (==)」列名反引号转义）**：
  - `table_view.rs` 新增 `build_filter_eq_expr`，列名统一用反引号包裹并转义 `\` 与 `` ` ``，覆盖 DSL 函数名（如 `lower`）、空格与引号列名。
- **N-23（行号点击选中模型与 `Ctrl+C` 作用域）**：
  - 点击 `#` 行号列仅选中整行并清空 `selected_cell`（`Ctrl+C` 复制整行 TSV）；`Ctrl+C` 增加 `active_modal.is_none() && center_tab == CenterTab::Table` 保护。
- **N-24（壁纸模糊滑块防线程风暴与解码前限制）**：
  - 模糊度滑块改为释放/失焦后触发（拖动不再每帧起线程）；`state.rs` 新增 `wallpaper_gen` 代数取消且切换时保留旧纹理不闪烁；`theme.rs` 改用 `image::ImageReader` 解码前限制（4000 万像素 / 256 MiB 分配上限），模糊路径上限降至 `1280 px`。
- **N-25（退出关闭真正有界预算）**：
  - `evidence` 新增 `close_evidence_fast_with_timeout`；`core-app` 的 `close_source_without_rehash` 用统一 `deadline` 约束 drain、`try_write` 重试与哈希等待（后端锁超时记录 `close_fast_backend_busy` 并尽力清理）。
- **N-26（超预算过滤 TextStream 续页游标）**：
  - 超预算过滤 `line_no:asc` 返回 `line:<next_0based_line>:<skip_matches>` 游标（兼容旧整数游标），按 1024 行批从最近检查点续扫，避免每页从文件头重扫。

### egui 桌面端视觉与交互修复 + 追加三 `N-28`（2026-12-19 晚）

- **启动窗口过小根治（`main.rs`）**：关闭 `eframe` 对无边框窗口几何尺寸的持久化（`persist_window: false`），避免 Windows 1.5x DPI 下还原历史 `maximized: true` / 异常尺寸造成启动缩成极小条状；补充首帧异常小尺寸兜底扩容至 `1360×860`。
- **窄窗顶栏防重叠与双段式切换控件（`chrome.rs`、`sidebar.rs`、`theme.rs`）**：
  - 视口宽度 `< 1220px`（或字号 `>= 14.5`）时自动切换为两行顶栏（第一行品牌 + 侧栏模式 + 窗口控制，第二行打开检材 + 工具胶囊自动换行）；宽窗严格预留右侧控件宽度，彻底消除与「别名 / 外观」重叠。
  - 将原单按钮翻转开关升级为始终双项可见的胶囊分段控件：`[工作副本 | 零拷贝]`、`[关联WAL | 单文件]` 与侧栏 `[主库+WAL | 仅主库]`。
- **弹窗顶部灰褐色根因修复（`theme.rs`、`modals.rs`）**：
  - 根因定位：`eframe` 持久化配置中 `theme_preference: System, fallback_theme: Dark`，原 `apply_visuals` 仅调用 `ctx.set_global_style(...)` 修改了单槽位样式，未锁定主题也未同步写入 light/dark 双槽位，导致 OS 主题切换后 `egui::Window` 内建标题栏及按钮/标签回退为 stock `Visuals::light()` 灰底（`widgets.open.weak_bg_fill`）；同时 `egui-0.38.1` 的 `Window::title_bar(true)` 会强制用 `widgets.open.weak_bg_fill` 覆盖自定义标题框颜色。
  - 修复：`apply_visuals` 强制锁定 `egui::Theme::Light` 并用 `ctx.all_styles_mut` 同步覆盖双槽位；所有弹窗改用 `.title_bar(false)` + 自绘亮冰蓝头部栏（`rgba(234,246,255,255)` + 底部细线 + 悬停红底 `×` 关闭按钮）。
- **删除记录恢复卡片芯片化重排（`modals.rs`、`inspector.rs`）**：对齐 Electron 版可读布局：WAL 旧帧采用暖米黄卡片与 `WAL帧#N` 标签，主库候选采用冰蓝卡片；标题行右侧固定 `复制` 与 `Hex` 按钮；主体字段改为逐项白底圆角芯片自动换行（`字段名=值` 等宽字体、支持单字段划选复制）。
- **侧栏边缘悬停自动弹出 + 常驻固定模式（`theme.rs`、`state.rs`、`sidebar.rs`、`inspector.rs`、`chrome.rs`、`modals.rs`）**：新增 `sidebar_pinned` / `inspector_pinned`（默认常驻，可于顶栏、面板标题或外观设置切换）；取消固定后释放全宽画布并在左右边缘保留细条提示，鼠标移至左/右边缘 `<= 14px` 即以毛玻璃浮层弹出，移出 `260ms` 后自动收起（弹窗打开时暂停、下拉框/拖拽期间保持展开）。
- **N-28（哈希失败态与墓碑文案一致性）**：工具栏与导出弹窗区分 `HashState::Computing`（百分比）、`Pending`（校验中）与 `HashState::Failed`（校验失败及原因）；修正 `inspector.rs` 中 ACHANGE 墓碑文案（「候选 Token（仅用于展示/回退排序）」与「含同表 Freeblock / UnallocatedGap 删除候选」）。

### 复审追加三/四修复（2026-12-20：`N-27` / `N-29` / `N-30` / `N-31` / `N-32` / `N-33`）

- **N-27（超预算过滤 TextStream `line_no:desc` 反向检查点续扫）**：`core-app/src/lib.rs` 新增 `parse_text_stream_desc_filter_cursor` 与 `rline:<exclusive_end_0based_line>:<skip>` 游标（兼容旧整数偏移），在 `index.count_complete` 时按 `1024` 行批从稀疏检查点反向读取，避免每页全量重扫（`total_estimate: None`）；补充集成测试 `n27_over_budget_text_stream_filter_desc_uses_reverse_resume_cursor`。
- **N-29（单列被覆盖 Freeblock 结构化兜底）**：`format-sqlite/src/recovery.rs` 在 `parse_overwritten_freeblock_record` 末尾为 `cols.len() == 1` 增加严格边界兜底——干净非空 UTF-8 文本直接恢复为字段值；精确 8 字节正常有限非零 IEEE-754 BE `f64`（`1e-12 <= |v| <= 1e15`）恢复为 `{value} (raw 8B: 0x{hex})`；非 UTF-8 任意非 8B 二进制噪声仍不产出伪记录。补充单测 `n29_single_column_overwritten_freeblock_recovers_text_and_real_with_raw_hex`。
- **N-30（CLI / session 导出哈希等待进度与超时控制）**：`cli/src/main.rs` 为 `Command::Export` 新增 `--no-wait-hash`、`--hash-timeout <secs>`、`--progress`；新增轮询式 `wait_hash_with_options`（`--progress` 或非 `--json` 超过 300ms 时向 `stderr` 输出百分比与耗时，不污染 `stdout` JSON）；`session_export` 保持默认 `wait_hash: true`，新增可选 `hash_timeout_secs` 并在未就绪时提示调用 `wait_hash`。补充单测 `n30_export_cli_parses_hash_wait_flags`。
- **N-31（宽窗单行顶栏防裁剪阈值上调）**：`chrome.rs` 将 `TITLEBAR_TWO_ROW_THRESHOLD` 提高到 `1380px`，宽窗左区改为自适应高度 `ui.vertical` 包裹 `horizontal_wrapped`（移除固定 `28px` 高度）。
- **N-32（边缘悬停自动弹出防误触加固）**：`state.rs` / `main.rs` 为关闭态增加 `140ms` 悬停延迟（`EDGE_PEEK_OPEN_DELAY`）、鼠标按下时禁止从关闭态触发（避开 `0..5px` 无边框缩放），并在侧栏未固定时为 `CentralPanel` 增加 `16px` 左右外边距。
- **N-33（弹窗仅头部拖动与关闭按钮无障碍标签）**：`modals.rs` 将 `egui::Window` 设为 `.movable(false)` 并由自绘亮冰蓝头部栏空白区驱动 `modal_positions` 拖动，避免 `WindowDrag::Anywhere` 干扰表格/内容操作；自绘 `×` 关闭按钮补充 `WidgetInfo::labeled(Role::Button, true, "关闭弹窗")`。
- **N-34（已知取舍记录）**：因 Windows 无边框 + 1.5x DPI 下 `eframe` 持久化恢复 `maximized: true` 会引发极小窗口，当前保留 `persist_window: false`（每次以 `1360×860` 启动，主题与侧栏常驻配置仍正常持久化）。

### 复审追加五修复（2026-12-20：`N-35` / `N-36` / `N-37`）

- **N-35（单列被覆盖 Freeblock 文本优先，修复 8B ASCII 误判 REAL）**：`format-sqlite/src/recovery.rs` 将单列兜底顺序改为先校验干净可打印 UTF-8 文本、再校验 8 字节正常有限非零 IEEE-754 BE `f64`，消除 `">abcdefg"` 等 8 字节文本被误标为浮点数的取证类型错误；补充单测断言。
- **N-36（CLI `--no-wait-hash` 中文错误提示与失败路径快速关闭）**：`cli/src/main.rs` 新增 `is_hash_not_ready_error` 同时匹配中文「哈希校验尚未完成」与英文 `hash`；命令返回错误（如 `--hash-timeout 0` / `--no-wait-hash`）时改用 `close_fast_on_exit`，避免退出路径再次阻塞于后台哈希等待与全量重哈希。
- **N-37（弹窗位置钳制与拖动基线）**：`desktop-egui/src/modals.rs` 改用自定义头部拖动与与 `work_area` 对齐的边界钳制（注：`pivot + current_pos` 缩放副作用已于 `N-40` 彻底替换为自绘 8 向独立缩放）。

### 验证基线

- `cargo fmt --all -- --check`：通过（0 差异）
- `cargo test --workspace --no-fail-fast`：**195 passed / 0 failed**（`core-app` 29+16、`desktop-egui` 12、`format-sqlite` 37、`fdbv` 10、`format-text` 16、`evidence` 13 等）
- `cargo clippy --workspace --all-targets -- -D warnings`：通过
- `cargo clippy --manifest-path core/crates/napi-bridge/Cargo.toml --all-targets -- -D warnings`：通过
- `cargo deny check`：`advisories ok, bans ok, licenses ok, sources ok`
- `node --test desktop/electron/security.test.cjs`：10/10 通过（上轮基线，本轮 TS 未改动）
- `npm.cmd run build:renderer`：`tsc --noEmit && vite build` 成功（上轮基线，本轮 TS 未改动）

### 已知待完成项（未纳入本轮或需另行环境验证）

- SQLCipher feature 编译与真实加密库运行验证（本机缺少 Perl/NASM 构建依赖）。
- egui GUI 实际窗口鼠标/键盘/IME 与退出交互人工测试（待本地同步后实测）。
- `ExportResult.sha256` 落盘实算回填、CLI `search --regex --ignore-case` 前置 `(?i)` 语义优化（本轮未选入，留待后续评估）。
- `desktop/src/api.ts` demo `searchLog` 返回对象补齐 `truncated_lines: 0`（当前通过可选类型兼容）。
- `N-01` 已于提交 `e0a9ca2` 与标签 `v0.3.4` 完成本地与远端发布。
