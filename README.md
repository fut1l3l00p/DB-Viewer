# ForensicDB Viewer

本地、**只读**、可扩展的取证数据库类文件查看器（开源项目，主仓采用 `MIT OR Apache-2.0` 双许可，由 `cargo-deny` 强约束禁用 GPL/LGPL/AGPL 依赖）。

采用 **纯 Rust `egui` 原生桌面端（`core/crates/desktop-egui`）+ Rust Core** 架构作为主桌面端，同时保留 **Electron + `napi-rs` + Rust Core** 的既有桌面实现（`desktop/`）作为兼容前端；本体聚焦**单文件/单数据库只读查看**，通过统一 `Record` 模型与独立进程 JSON-RPC 2.0 插件体系支持同软件多库关联、时间线聚合与许可证隔离格式扩展。

---

## 当前状态（v0.3.5 — 纯 Rust `egui` 桌面端、MCP Server、深度解码链、通用时间线与插件完整性加固）

- **分层只读与异步 SHA-256 导出门禁**：默认只读句柄 / `memmap2` 流式读取，SQLite「主库 + WAL」视图使用受控工作副本保护原件零写入；后台异步计算 SHA-256 并在校验完成前门禁导出；关键操作记录至 `sessions.jsonl`。
- **3 阶段格式探测管线（不依赖扩展名）**：魔数匹配 → 头部校验 → 启发式与高熵加密检测（疑似 SQLCipher / 加密 MMKV / 加密 Realm 明确提示），附带中文格式元信息。
- **内置格式解析器（MIT / Apache-2.0 / BSD）**：
  - **SQLite（双层架构）**：加固只读 `rusqlite` 高层查询（keyset 分页、双视图切换、只读 SQL 控制台、预留 SQLCipher 参数化打开）+ 纯 Rust 低层页/B-Tree/Freelist/WAL 读取、偏移反查与删除/未分配记录残留扫描；
  - **Apple plist**（XML / `bplist00` 树视图与扁平表）；
  - **LevelDB**（SSTable / Snappy / 删除 Tombstone 标记）；
  - **腾讯 MMKV**（支持 `ff ff ff 07` 现代布局与 `.crc` 配套，保留最新与历史覆盖值）；
  - **Protobuf & 通用 BLOB 递归解码链**（无 Schema wire 解析 + `FileDescriptorSet` `.binpb` 描述符导入；`gzip`/`zlib`/`zstd`/`lz4`/`bplist00`/`NSKeyedArchiver`/`CBOR`/`MessagePack`/`json`/`base64`/`protobuf`/`utf8` 逐层解码链）；
  - **本地只读 MCP Server**（`fdbv mcp`，stdio JSON-RPC 2.0，暴露 15 个只读取证工具）与**通用时间线视图**（JSON/JSONL 导入、按日柱状图、按来源安全回跳原表或 Hex）；
  - **轻量通用文本**（JSON 树、XML / 文本日志）及未知二进制流式 Hex 兜底。
- **显示过滤器 DSL、多纪元时间戳与 CJK 字节搜索**：Wireshark 风格字段级过滤（59 用例零差异差分测试）；独立时间戳引擎支持 11 种数值纪元 + UUIDv1/v7，提供置信度排序与**手动下拉选择纪元**；字节搜索支持 UTF-8 / UTF-16LE / UTF-16BE / Latin-1 / **GB18030 / Big5 / Shift-JIS**、Hex 通配符与字节正则。
- **独立进程 JSON-RPC 2.0 插件体系（`plugins/`）**：
  - `wechat-ios-timeline`（微信 iOS 动态 `Chat_<md5>` + 联系人 + 朋友圈时间线）
  - `whatsapp-ios-timeline`（WhatsApp iOS 消息与群成员变更时间线）
  - `apple-ios-timeline`（Apple iOS Safari / 短信 / 通话 / 日历 / 照片 / 交互记录聚合）
  - `instagram-ios-timeline`（Instagram iOS 登录账号、活动时间线与安全告警）
  - `realm-format-plugin`（Realm `T-DB` / `AAAA` 节点解析与加密识别）
  - `wechat-android-key-helper`（Android 微信旧版/新版 SQLCipher 密钥推导）
  - `templates/python-plugin`（通用独立进程插件模板，供扩展 Berkeley DB / libesedb 等）

---

## 仓库结构

- `core/crates/model/`：统一 `Record`、`FormatParser`、`ParserCapabilities`、`PageAccess`
- `core/crates/timestamp/`：独立多纪元时间戳解释器
- `core/crates/format-detect/`：3 阶段格式探测与加密启发式引擎
- `core/crates/evidence/`：分层只读、`memmap2` 视图、异步 SHA-256 门禁与 `sessions.jsonl`
- `core/crates/format-sqlite/`：加固只读 SQLite 高层引擎 + 纯 Rust 页/WAL/删除恢复底层引擎
- `core/crates/format-plist/`、`format-leveldb/`、`format-mmkv/`、`format-protobuf/`、`format-text/`：内置解析器与 BLOB 解码链
- `core/crates/filter/`、`byte-search/`、`export/`：过滤 DSL、多编码字节搜索与 CSV/JSONL 导出
- `core/crates/plugin-host/`：声明式 App 语义 Profile、JSON-RPC 2.0 进程插件宿主与离线翻译接口
- `core/crates/service/`、`core-app/`、`cli/`：统一服务编排与 `fdbv` CLI
- `core/crates/desktop-egui/`：纯 Rust `egui`/`eframe` 原生桌面端（二进制名 `forensic-db-viewer`）
- `core/crates/napi-bridge/`：`napi-rs` 原生 Node/Electron 异步扩展（`.node`）
- `desktop/`：既有 Electron 35 主进程、Preload 安全桥、React + TypeScript + Vite 前端与 Windows 打包配置（兼容保留）
- `plugins/`：首批 6 个独立进程取证插件与开发模板
- `docs/`：[DSL 语法规范](docs/dsl-spec.md)

---

## 构建与运行

### 1. Rust 测试、静态检查与许可证审计

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check licenses
```

### 2. 构建纯 Rust `egui` 桌面端（主前端）

```bash
cargo run --release -p forensic-db-desktop-egui
```

Linux 构建需安装 `libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libgl1-mesa-dev`。Windows Release 流水线同时产出 `forensic-db-viewer.exe` 与 `fdbv.exe`。

### 3. 编译 `napi-rs` 原生扩展与既有 Electron 桌面端（兼容保留）

```powershell
# 编译 Rust 原生扩展并复制到 desktop/native/
cargo build --release --manifest-path core/crates/napi-bridge/Cargo.toml
Copy-Item -Force core\crates\napi-bridge\target\release\forensic_db_napi.dll desktop\native\forensic-db-napi.node

# 构建前端并打包 Windows 免安装双击版 (.exe)
cd desktop
npm.cmd install
npm.cmd run pack:dir
```

Electron 打包产物位于 `desktop/release/win-unpacked/ForensicDB Viewer.exe`，可直接双击运行。

- **已知边界说明**：
  - **工作副本生命周期与多实例隔离**：每个工作副本目录在打开期间持续持有 OS 级独占锁（`.owner.lock`）并记录 `.owner.json` 租约；启动孤儿清理仅在确认锁已释放且归属进程已退出（支持 Linux/Windows/macOS）并超过安全时限时才回收，存活外部进程或持锁目录绝不因时间阈值被误删；关闭数据源时先触发源级取消并等待在途查询/SQL 控制台/搜索释放句柄后再删除工作副本：若等待超时仍有活动句柄则返回 `ServiceError::Busy`，恢复 `closing_cancel`、活动 `QueryId` 与源注册状态以便继续使用或重试关闭（排空期间已被取消的在途字节搜索保持 `cancelled` 状态，可随时发起新搜索）；若删除副本失败则保留激活状态与锁，先校验工作副本主文件及 `-wal` 等伴随文件完整性后再按原参数重建后端（含 SQLCipher；若副本已部分删除或无法重开则剥离入延迟清理队列并报错，不降级为 `Raw` 也不重开缺失 WAL 的残缺视图）；若副本已删而仅后置原件校验/审计日志失败，则直接注销源而不产生僵尸条目；插件临时源（ephemeral）关闭超时或失败时隔离至内部待清理队列（不暴露于 `list_sources`）并记录审计日志等待重试；桌面端额外启用 `app.requestSingleInstanceLock()`。
  - **删除恢复（`recover_deleted_report`）与 CLI 兼容**：扫描主库 B-Tree 未分配间隙、freeblock、freelist trunk/leaf 以及通过 salt/checksum 与提交事务边界（`db_size_after_commit > 0`）校验的**已提交且被后续已提交帧覆盖的历史 WAL 旧帧**（未提交尾帧与 live 最新已提交帧不会被误标为删除）；前端 `PageExplorerModal` 已完整接入 `RecoveryReport`（含 `pages_scanned`/`total_pages`/`wal_frames_total`/`wal_frames_scanned`/`wal_truncated`/`truncated_pages`/`truncated_results`）。CLI `fdbv recover-deleted --json` 保留 `RecoveryReport` 结构并同时附带 `source_id`/`max_pages_budget`/`truncated` 向后兼容字段。
  - **查询与异步字节搜索**：前台分页使用主只读连接，后台 `COUNT(*)`（含非 pushdown 流式过滤与 SQLCipher）使用独立只读计数连接；前端首屏、翻页与后台计数均通过 `start_query`/`fetch_query_page`/`count_query`/`cancel_query` 与代数守卫管理，切换数据源/表/过滤或卸载时自动取消旧查询并丢弃过期响应；异步字节搜索支持实时字节进度、截断原因（`max_hits` / `preview_budget`）、模态关闭/卸载自动取消与单 BLOB 64 MiB 上限。
  - **翻译功能边界**：完整桌面翻译 UI、侧车缓存与 OpenAI/Strata 兼容 provider 规划在后续版本；当前仅提供加固的本地 `argos-translate` CLI 后端（stdin 传参 + 语言码校验 + 64 KiB 上限 + 超时 kill）。
  - **SQLCipher 平台说明**：Windows 本地源码编译启用 `sqlcipher` feature 需先安装 Perl 与 NASM（GitHub Actions Release 流水线已固定版本并执行 Windows SQLCipher feature 测试与 CLI smoke 验证）。插件路径打开 SQLCipher 时将 `kdf_iter` 限制在 `1..=512000` 并在解密前后检查 deadline，但底层 `SqliteSource::open_sqlcipher` 执行 KDF 推导期间不可中途打断，仅在返回后判定超时。
  - **文档仓库策略**：`.gitignore` 仅保留公开规范文档 `docs/dsl-spec.md`，其余规划草稿为本地工作文档不随仓库发布。

---

## 许可证与合规声明

- 主仓库采用 `MIT OR Apache-2.0` 双许可，主仓不引入任何 `GPL`/`LGPL`/`AGPL` 依赖（由 `deny.toml` 与 `cargo-deny` 强约束）。
- 本工具仅用于有合法授权的电子数据取证、安全研究与竞赛场景。
