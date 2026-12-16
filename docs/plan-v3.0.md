# ForensicDB Viewer 项目企划与架构设计（v3.0 定稿）

> 文档状态：v3.0 定稿（已评审确认，进入阶段 1 实施）
> 日期：2026-12-15
> 历史版本：[plan-v2.1.md](plan-v2.1.md)（归档留存）
> 许可协议：主仓 `MIT OR Apache-2.0` 双许可，由 `deny.toml` 与 `cargo-deny` 强约束禁用 GPL/LGPL/AGPL 依赖；copyleft 或重型 C++ 格式解析器通过独立进程插件分仓隔离。

---

## 1. 产品定位与核心边界

### 1.1 定位
**本地、只读、清爽、可扩展的数据库类文件查看器**。

它**不是**重型综合取证平台（不做案件管理系统、不做磁盘镜像挂载、不做虚拟文件系统、不做实体关系图或整套取证报告）。核心目标是：
1. 以**零修改原件**的方式，快速打开、浏览、筛选、搜索、导出本地常见数据库与序列化文件；
2. 在 Rust Core 层提供**统一的数据抽象与底层取证接口**（格式探测、能力分级、统一 `Record`、独立时间戳解码、页级/块级读取、加密识别），既服务本体单文件查看，也为上层插件（跨库联动、App 语义、时间线聚合）提供稳固底座。

### 1.2 「单库本体 + 插件化扩展」边界

| 归属 | 职责范围 |
|---|---|
| **本体核心（Core + Desktop UI）** | 1. 聚焦**单个文件 / 单个数据库**（自动识别并纳管同库配套文件，如 SQLite 的 `-wal` / `-shm` / `-journal`、LevelDB 的同目录 SST/LOG/MANIFEST）。<br>2. 提供多标签页独立浏览（同时开多个文件时各自独立，本体不做跨库硬编码耦合）。<br>3. 暴露统一的 `Record` 流接口、只读底层页/块接口、App 语义 Profile 接口、进程插件 RPC 协议与时间线视图容器扩展点。<br>4. 预留轻量的「按 App Profile/插件打开同软件数据库目录」入口，由对应插件决定如何关联同软件多库。 |
| **插件 / 语义 Profile 层** | 1. **同软件多库目录适配**（如 WhatsApp `msgstore.db` + `wa.db`、微信多库目录）。<br>2. **按软件定制的时间线聚合**：不同 App 存储逻辑差异大，由对应软件插件/Profile 按本体 `Record` 规范输出统一时间线事件，本体通用时间线容器承接渲染。<br>3. **独立格式插件**：许可证受限（Berkeley DB AGPL、libesedb LGPL）或依赖过重（Realm C++ `realm-core`）的格式。<br>4. **解码器与密钥推导辅助插件**：微信/QQ 密钥推导、自定义 BLOB 解码等。 |

---

## 2. 总体技术架构

```mermaid
flowchart TD
    subgraph Desktop["Electron 桌面端 (desktop/)"]
        Renderer["React + TypeScript + Vite 渲染进程"]
        Preload["Preload 安全桥 (contextBridge)"]
        Main["Electron 主进程 (窗口/菜单/文件对话框/IPC)"]
        Renderer <--> Preload
        Preload <--> Main
    end

    subgraph Bridge["原生桥接层 (core/crates/napi-bridge)"]
        Napi["napi-rs (.node 原生模块 + AsyncTask 线程池)"]
    end

    subgraph Core["Rust Core Workspace (core/crates/)"]
        Service["service / core-app (统一服务编排)"]
        Evidence["evidence (分层只读 / memmap2 / 异步SHA-256 / 会话日志)"]
        Detector["format-detect (魔数 → 头部校验 → 启发式 + 加密识别)"]
        Parsers["内置解析器 (SQLite双层 / plist / LevelDB / MMKV / Protobuf / 文本)"]
        Model["model (Record / FormatParser Trait / Capabilities / PageAccess)"]
        Timestamp["timestamp (独立多纪元解释器: 自动+手动)"]
        Filter["filter (Wireshark 风格 DSL + 下推 + 流式求值)"]
        Search["byte-search (流式多编码 / Hex通配符 / 正则)"]
        Export["export (CSV / JSONL + 基础来源头)"]
        PluginHost["plugin-host (独立进程 JSON-RPC 2.0 + App Profile)"]
    end

    CLI["Agent 友好 CLI (fdbv --json)"]

    Main <--> Napi
    Napi <--> Service
    CLI <--> Service
    Service --> Evidence
    Service --> Detector
    Service --> Parsers
    Service --> Model
    Service --> Timestamp
    Service --> Filter
    Service --> Search
    Service --> Export
    Service --> PluginHost
```

### 2.1 Electron + `napi-rs` 核心约束
- **为什么用 Electron**：自带 Chromium，彻底消除 Windows WebView2 版本差异；开发者工具（DevTools）与 Node.js 生态成熟；窗口、菜单、多标签交互可控。
- **为什么用 `napi-rs`**：Rust Core 编译为平台原生 `.node` 模块供 Electron 主进程直接调用。大块二进制（Hex 页、BLOB、表格分页结果）通过 `Buffer` / `Uint8Array` 直接传递，避免 base64 膨胀与子进程 HTTP/JSON 序列化开销。
- **线程与防卡顿红线**：所有磁盘 I/O、SHA-256 计算、SQLite 查询、页级扫描、字节搜索必须在 Rust 异步线程池（`napi::tokio` / `AsyncTask`）中执行，严禁阻塞 Electron 主进程事件循环或渲染进程。
- **打包形态**：Windows 同时保留便携版（解压即用目录/zip）与安装包（NSIS）构建配置；Linux 保持 Rust Core 与 Electron 跨平台兼容。
- **CLI 共用核心**：`fdbv` CLI 直接链接 `core-app`，与 Electron 共享完全一致的解析、过滤、搜索、导出能力，支持 `--json` 非交互输出供脚本与 AI Agent 调用。

---

## 3. 核心层设计细则

### 3.1 分层只读与异步哈希门禁（务实证据安全）
不引入繁琐的操作者登记、操作序列重放配方或法庭级确定性认证，聚焦直接有效的文件只读与完整性保护：

1. **只读打开与流式访问（`memmap2` + 分页句柄）**：
   - 所有检材文件默认通过**只读文件句柄**与 `memmap2`（或按页安全读取回退）访问，避免将数 GB 文件整体读入内存。
   - 打开时记录文件大小与 `mtime`；当文件为空、跨平台映射受限或外部进程改动文件大小时，安全降级为只读分页句柄读取，避免 UB 崩溃。
2. **分层处理 SQLite WAL**：
   - **原始字节 / 页级读取 / 仅主库视图**：直接对原件走只读句柄 + `memmap2`（零复制）。
   - **SQLite「主库 + WAL」引擎查询视图**：将主库与同名 `-wal` / `-shm` / `-journal` 整体复制到受控临时工作副本目录（超过可配置阈值如 2 GB 时提示确认，可切换零复制仅主库视图），确保原件目录绝对零写入。
3. **打开即算 SHA-256（异步 + 导出门禁）**：
   - 打开文件时立即登记路径、大小、`mtime` 并允许立即只读浏览；同时后台流式计算 SHA-256（状态栏展示进度）。
   - **门禁规则**：SHA-256 计算完成前，界面标注「哈希校验中」并**禁用导出**；计算完成后自动解锁导出，并将关键操作记录到本地 `sessions.jsonl`。
   - 关闭文件或导出前快速复核原件大小与 `mtime`，发现外部改动立即告警。

### 3.2 格式探测管线（不依赖扩展名）
输入任意文件路径，不依赖扩展名，按三阶段管线探测：

```mermaid
flowchart LR
    Input["只读文件头部 + 尾部采样"] --> Stage1["1. 魔数匹配 (Magic Bytes)"]
    Stage1 -->|命中| Stage2["2. 头部结构校验 (Header Validation)"]
    Stage1 -->|未命中| Stage3["3. 启发式与加密特征检测"]
    Stage2 -->|校验通过| Meta["输出 FormatDetectionResult"]
    Stage2 -->|校验失败| Stage3
    Stage3 --> Meta
```

- **探测结果 `FormatDetectionResult`**：
  - `format_id`（`sqlite3`、`bplist00`、`xml_plist`、`leveldb`、`mmkv`、`protobuf`、`json`、`xml`、`text_log`、`unknown_binary`）
  - `confidence`（`Certain` / `High` / `Medium` / `Low`）
  - `encryption: Option<EncryptionHint>`（明确识别疑似加密 SQLite / SQLCipher、加密 MMKV、加密 Realm 等，给出明确提示而非模糊报错）
  - `metadata: FormatMetadata`：中文格式名称、常见来源平台、取证相关性说明、规范参考链接。

### 3.3 文件抽象层、能力分级 Trait 与统一 `Record` 模型

1. **统一文件抽象 `EvidenceFile`**：封装只读句柄、`memmap2`/分页视图、SHA-256 状态、配套附属文件与 `FormatDetectionResult`。
2. **解析器 Trait 与能力声明**：
   ```rust
   pub struct ParserCapabilities {
       pub supports_tables: bool,
       pub supports_tree: bool,
       pub supports_kv: bool,
       pub supports_sql_query: bool,
       pub supports_page_access: bool,
       pub supports_deleted_recovery: bool,
       pub supports_wal: bool,
       pub supports_encryption: bool,
       pub supports_timestamp_hints: bool,
   }
   ```
   - 单文件查看时按能力提供最顺手的原生视图（SQLite 表格 + SQL 控制台、plist/JSON/Protobuf 树视图、LevelDB/MMKV 键值表、任意格式 Hex/页结构视图）。
3. **统一数据模型 `Record`**：
   ```rust
   pub struct Record {
       pub source_file: String,
       pub format: String,
       pub container: String,                    // 表名 / 集合名 / 分区名
       pub key: Option<String>,                  // 主键 / rowid / KV key / 树路径
       pub values: IndexMap<String, CellValue>,
       pub timestamps: Vec<TimestampCandidate>,
       pub deleted_flag: DeletedStatus,          // Live / Deleted / Unallocated / WalOldFrame
       pub raw_offset: Option<ByteSpan>,         // 原始文件偏移与长度
   }
   ```
   - 导出引擎、通用流式过滤器及未来接入的时间线/多库关联插件均消费标准 `Record` 流。

### 3.4 双层 SQLite 架构与页级/块级底层访问
- **高层查询引擎**：保留加固的 `rusqlite`（`SQLITE_OPEN_READONLY` + `query_only=ON` + `trusted_schema=OFF` + `DEFENSIVE=1` + 只读 authorizer + progress 中断 + keyset 分页 + DSL `WHERE` 下推 + SQLCipher 扩展）。
- **底层页级引擎（纯 Rust）**：基于 `EvidenceFile` 只读页接口，直接解析 SQLite 100 字节文件头、B-Tree 页头（interior/leaf table/index）、Cell 指针数组、Freelist trunk/leaf 链、页内 Freeblock 与未分配空间，以及 `-wal` 文件头与每一帧（frame）。
- **其他格式块级访问**：LevelDB（SST block / WAL log record）与 MMKV（protobuf append 日志）同样通过 `PageAccess` / `ByteSpan` 暴露原始偏移。

### 3.5 独立时间戳解释器（自动识别 + 手动选择）
独立为 `timestamp` crate，供所有格式解析器与检查器共用：
- **支持纪元**：Unix 秒 / 毫秒 / 微秒 / 纳秒、Apple Cocoa（2001-01-01）、Chrome/WebKit（1601-01-01 微秒）、Windows FILETIME（1601-01-01 100ns）、HFS+（1904-01-01）、.NET ticks、SQLite Julian Day、OLE Automation Date、UUIDv1/v7 时间戳。
- **自动 + 手动双模式**：
  - **自动模式**：任意 64 位整数/浮点数输入，按「合理年份区间（2000–2035）+ 字段名线索 + 格式来源平台」输出带置信度排序的候选时间。
  - **手动选择模式**：支持用户在列头或检查器下拉菜单中直接手动指定当前列/字段的时间纪元（或「保持原始值不解码」），并自由切换时区（默认 `UTC+8`）。

### 3.6 导出格式
- **CSV**：UTF-8 BOM + 同名 `.meta.json` 基础来源头（原件路径、SHA-256、导出时间、视图模式、过滤表达式）。
- **JSON Lines（`.jsonl`）**：首行 `_meta` 来源头，后续每行输出结构化 `Record`（含来源、原始偏移、原始值与时间解码值、删除状态标记）。

---

## 4. 格式支持矩阵与必做插件规划清单

### 4.1 Core 内置格式

| 类别 | 格式 | 许可证 / 实现方式 | 核心能力 |
|---|---|---|---|
| **主力内置（5 种）** | **SQLite（含 SQLCipher）** | MIT/Apache-2.0（`rusqlite` + 纯 Rust 页级层；SQLCipher BSD 3-Clause） | 表格、SQL 控制台、双视图（主库/WAL）、页级检查、偏移反查、删除恢复、加密识别与解密 |
| **主力内置（5 种）** | **plist（XML / bplist00）** | MIT/Apache-2.0（纯 Rust） | 树视图、扁平表视图、Cocoa 时间解码、内嵌 BLOB 跳转 |
| **主力内置（5 种）** | **LevelDB** | MIT/Apache-2.0（纯 Rust 解析 SST/LOG/MANIFEST） | KV 视图、压缩块读取、历史覆盖/Tombstone 识别 |
| **主力内置（5 种）** | **MMKV** | MIT/Apache-2.0（纯 Rust 解析头部 + protobuf append 日志） | KV 视图、`.crc` 加密识别与解密接口、append 历史记录 |
| **主力内置（5 种）** | **Protobuf** | MIT/Apache-2.0（纯 Rust wire 解析 + 可选 `.proto` 描述符） | 独立文件查看 + BLOB 逐层解码链 + varint 时间戳识别 |
| **轻量内置** | **JSON / XML / 文本日志** | MIT/Apache-2.0（纯 Rust） | 树/结构化文本高亮、编码识别（含 GB18030/Big5/Shift-JIS）、时间戳识别 |
| **兜底内置** | **未知二进制** | 内置 | 流式分页 Hex 视图 + 字节搜索 + 选中字节实时多类型解释 |

### 4.2 规划必做的插件与 Profile 清单（分仓/扩展交付）

所有外部插件统一通过 **独立进程 + JSON-RPC 2.0 over stdio（Content-Length 分帧）** 接入，不污染主仓 `MIT OR Apache-2.0` 许可证，也不增加主二进制体积：

| 插件类型 | 插件名称 | 实现/许可证说明 | 目标场景与核心能力 |
|---|---|---|---|
| **格式插件** | **Berkeley DB 插件** | 独立插件仓（AGPL 隔离） | 解析 Linux/老旧应用常见的 Berkeley DB `.db` 文件，输出标准 `Record` 与 KV 视图 |
| **格式插件** | **ESE / Jet Blue 插件（`libesedb`）** | 独立插件仓（LGPL 隔离） | 解析 Windows `WebCacheV01.dat`、`Windows.edb`、`Current.mdb` 等 ESE 数据库 |
| **格式插件** | **Realm 插件** | 独立插件仓（基于 `realm-core` Apache-2.0 C++ 或 Python/Node 封装，避开主仓 C++20/CMake 重依赖） | 解析 Android/iOS 移动 App 常见的 `.realm` 数据库（具体 C API 立项时实测确认） |
| **辅助插件（密钥推导）** | **微信密钥推导插件** | 独立插件（Python / Rust） | 支持按 Android IMEI + uin 等公开规则推导 `EnMicroMsg.db` 等 SQLCipher 密钥与参数 |
| **辅助插件（密钥推导）** | **QQ / NTQQ 密钥与去头插件** | 独立插件（Python / Rust） | 处理 QQ/NTQQ 数据库自定义文件头剥离与密钥参数推导（按版本迭代） |
| **辅助插件（密钥推导）** | **WhatsApp `.crypt14/15` 辅助插件** | 独立插件（Python / Rust） | 配合用户提供的密钥文件解码加密备份并交由本体 SQLite 引擎只读查看 |
| **解码器插件** | **自定义 BLOB 解码链插件** | 独立插件 + 内置常用解码器 | 支持 `gzip` / `zlib` / `zstd` / `bplist` / `protobuf` / `base64` / App 专属二进制结构体逐层展开（如 Apple `NoteStore.sqlite` 备忘录正文） |
| **App 语义 & 时间线插件** | **微信语义与时间线插件** | 声明式 Profile + 扩展插件 | 适配 Android / iOS / PC 微信消息、联系人、朋友圈、文件索引等多库关联，并按统一 `Record` 输出微信时间线 |
| **App 语义 & 时间线插件** | **QQ / NTQQ 语义与时间线插件** | 声明式 Profile + 扩展插件 | 适配 QQ/NTQQ 聊天记录、好友与群组库关联及时间线输出 |
| **App 语义 & 时间线插件** | **WhatsApp 语义与时间线插件** | 声明式 Profile + 扩展插件 | 适配 Android（`msgstore.db` + `wa.db` 关联）与 iOS（`ChatStorage.sqlite` + `ContactsV2.sqlite`）消息/联系人映射与时间线 |
| **App 语义 & 时间线插件** | **Safari / Apple 生态语义与时间线插件** | 声明式 Profile + 扩展插件 | 适配 Safari `History.db` / `Bookmarks.plist` / `Downloads.plist`、iCloud `CloudTabs.db` / `Photos.sqlite` / `NoteStore.sqlite` 与 Cocoa 时间线 |

---

## 5. 保留的既有核心能力

1. **Wireshark 风格显示过滤器 DSL**：字段级表达式、严格类型语义、SQLite `WHERE` 参数化下推与通用 `Record` 流式求值。
2. **原始字节搜索**：多编码（UTF-8 / UTF-16LE / UTF-16BE / GB18030 / Big5 / Shift-JIS / Latin-1）、Hex 通配符（`??`）、限长字节正则，点击命中直达 Hex 偏移并支持 SQLite 偏移反查。
3. **声明式 App 语义 Profile** 与 **独立进程插件宿主**。
4. **Agent 友好 CLI（`fdbv --json`）**。
5. **离线翻译**（Argos 默认 + OpenAI 兼容可选）。
6. **中文优先与主题可扩展**：文案抽离语言包，支持浅色/深色及自定义主题 JSON。

---

## 6. v0.1 现有资产复用评估

| 现有模块 | 处置策略 |
|---|---|
| `core/crates/filter` | 拆出 `timestamp.rs` 为独立 `timestamp` crate；DSL 词法/语法/校验/下推/流式求值与 59 用例差分测试直接复用。 |
| `core/crates/byte-search` | 复用核心算法，底层接入 `EvidenceFile` 的 `memmap2`/分页只读接口。 |
| `core/crates/export` | 复用导出逻辑，扩展支持统一 `Record` 流。 |
| `core/crates/format-plist` | 复用解析逻辑，实现新 `FormatParser` Trait。 |
| `core/crates/format-sqlite` | 保留加固 `rusqlite` 高层查询引擎；新增纯 Rust `page.rs` / `wal.rs` 低层页/WAL/Freelist 读取模块。 |
| `core/crates/evidence` | 升级为分层只读（默认只读句柄/`memmap2` + SQLite WAL 受控副本）+ 异步 SHA-256 导出门禁。 |
| `core/crates/service` & `core-app` | 接入 `FormatDetector`、`FormatParser`、`ParserCapabilities`、`Record` 与页级接口。 |
| `core/crates/cli` | 同步新服务契约并扩展页级/探测子命令。 |
| `ui/` (React + Vite) | 剥离 `ui/src-tauri/`，迁移至 `desktop/`（Electron + `napi-bridge`），复用前端组件、样式与语言包。 |

---

## 7. 三阶段实施路线图

### 阶段 1：Electron 换壳 + Rust Core 新底座（目标：v0.2）
1. **Core 底座重构**：
   - 新增 `model`（`Record`、`FormatParser` Trait、`ParserCapabilities`、`PageAccess`、`EncryptionHint`、`FormatMetadata`）；
   - 新增独立 `timestamp` crate（支持 12 种常见纪元、置信度打分、手动指定纪元解码）；
   - 新增 `format-detect`（魔数 → 头部校验 → 启发式 + 加密识别 + 格式元信息）；
   - 升级 `evidence`（`memmap2` + 分页只读回退 + 异步 SHA-256 导出门禁 + SQLite WAL 受控工作副本）。
2. **内置解析器与核心服务升级**：
   - `format-sqlite` 增加纯 Rust 低层页/文件头/Freelist/WAL 帧解析（暴露 `PageAccess`）；
   - `format-plist` 适配新 Trait；新增轻量 `format-text`（JSON / XML / 文本日志）；
   - 升级 `service` / `core-app` / `cli`，全工作区测试、`clippy`、`cargo-deny` 通过。
3. **Electron + `napi-rs` 桌面端落地**：
   - 新增 `core/crates/napi-bridge`（`napi-rs` + 异步线程池，零阻塞主进程）；
   - 搭建 `desktop/`（Electron 主进程 + Preload + 迁入 React/Vite UI，新增格式元信息展示、加密提示、手动/自动时间戳选择器、页结构基础视图，配置 Windows 便携版与 NSIS 构建），移除 `ui/src-tauri/`。

### 阶段 2：主力内置格式 + SQLCipher + 偏移反查（目标：v0.3）
- 内置 **SQLCipher** 解密支持、**只读 SQL 控制台**；
- 内置 **LevelDB**、**MMKV**、**Protobuf**（含 BLOB 逐层解码链）；
- SQLite **偏移反查（Hex 偏移 → 页 → 表 → 行 / freelist / 未分配区）**与空闲区高亮；
- GB18030 / Big5 / Shift-JIS 搜索与预览；完整 Agent 友好 CLI（`fdbv --json`）。

### 阶段 3：深度恢复 + 插件生态与离线翻译（目标：v0.4+）
- 基于纯 Rust 页级引擎的 **SQLite 删除记录恢复**（freelist / freeblock / unallocated / WAL 旧帧）；
- **声明式 App 语义 Profile** 与 **独立进程插件宿主（JSON-RPC 2.0）**；
- 交付第 4.2 节规划的独立分仓插件（Berkeley DB / libesedb / Realm / 微信与 QQ 密钥推导 / 各软件多库与时间线插件）；
- 接入 **离线翻译**（Argos + OpenAI 兼容）与 Linux 跨平台打包验证。
