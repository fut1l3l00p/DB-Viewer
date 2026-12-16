# ForensicDB Viewer 项目企划与计划书 v2.1

> 文档状态：v2.1 定稿（开源项目规划，准备进入 M0）
> 日期：2026-12-15
> 上一版：`C:\Users\u_ruby\Desktop\ForensicDB-项目企划与计划书.md`（v1，保留不动）
> 评审记录：`ForensicDB-企划评审报告.md`（Antigravity 会话产物）
> 说明：本文件只含需求、架构与工程计划，不含实现代码。评审通过后再搭建工程。
> 标注约定：「需实测」= 依据公开文档/经验的判断，本机尚未验证，在 M0 技术验证里确认；「待样本验证」= 目标 App 的文件名/表结构来自公开资料，需真实或脱敏样本确认。

---

## 0. 一页摘要

本地、**只读**、可扩展的数据库类文件查看器，面向 Android / iOS / macOS / Windows / Linux 取证中遇到的 SQLite（含 SQLCipher）、plist 以及通过插件接入的其他格式。重点在查看、筛选、原始字节搜索和导出，**不是**完整的取证分析平台。

核心能力（按版本落地，见 §2.3）：

1. **证据入口**：打开即登记原件哈希，所有解析都在工作副本上进行，关闭时复核原件。
2. **统一查看**：多标签页；表格 / 树 / Hex / 检查器。
3. **时间戳解码**：自动识别常见纪元，默认 UTC+8 显示，可切换时区，始终可查看原始数值。
4. **显示过滤器**：类 Wireshark 的字段级表达式，优先下推为 SQLite `WHERE`。
5. **字节搜索 + 偏移反查**：Raw/BLOB 搜索，命中可反查到 SQLite 页 → 表 → 行，空闲区域高亮。
6. **导出**：CSV/JSON，附带来源信息头。
7. **会话日志**：自动记录打开、哈希、副本、过滤、导出，便于复核。
8. **扩展体系**：声明式语义配置（App 语义）+ 格式插件 + 解码器插件 + 辅助插件（如密钥推导），后三类为独立进程。
9. **离线翻译**（v0.3+）：Argos 默认，OpenAI 兼容接口可选。

技术主线：

| 项 | 选择 |
|---|---|
| 核心 | Rust **库**（Service trait），不单独跑守护进程 |
| UI | Tauri 2 + TypeScript + React + Vite，通过 Tauri IPC（commands + Channel）调用核心 |
| CLI | M1 极简调试 CLI；v0.2/v0.3 完善为 Agent 友好 CLI（`--json` / 非交互子命令），与 UI 共用 `core-service` |
| 可选传输 | HTTP 适配器（供 CLI/脚本/替换外壳使用），默认不启用 |
| 插件 | 独立进程 + JSON-RPC 2.0（stdio，Content-Length 分帧），语言不限 |
| 界面语言 | 先做中文（文案抽离为独立语言包），其他语言后续以语言包/插件形式扩展 |
| 平台 | Windows 优先；所有核心依赖保持跨平台，Linux 作为第二平台 |
| 用途 | 开源项目（主仓 MIT OR Apache-2.0；copyleft 插件分仓隔离，见 §15） |

### 0.1 相对 v1 的主要变更

| 变更 | 原因 |
|---|---|
| 新增「证据入口 + 工作副本 + 复核」模型（支持自选副本目录与 2 GB 提示阈值） | v1 的插件可直接打开原件，只读保证有漏洞 |
| 核心改为库 + Tauri IPC，HTTP 改为可选适配器 | 去掉端口、token、守护进程生命周期和 base64 传二进制的成本 |
| 补齐 Agent 友好 CLI 规划 | 与 UI 共用 `core-service`，便于 AI Agent 以 `--json` 非交互调用 |
| 明确中文优先 + 文案抽离 | 首版聚焦中文体验，其他语言后续通过语言包/插件扩展 |
| App 语义改为声明式语义配置 | 语义层本质是 SQL + 字段标注；做成进程插件需要反向查询核心，复杂度翻倍 |
| SQLCipher 并入内置 SQLite 适配器，v0.2 交付 | 微信/QQ 主要使用 SQLCipher，同一查询引擎不应放进插件 |
| 新增时间戳解码、偏移反查、导出、会话日志、只读 SQL 控制台 | 取证查看的基本能力，v1 缺失 |
| SQLite 连接安全加固、插件加载白名单 | 检材数据库与检材目录都是不可信输入 |
| 翻译移到 v0.3 | 用户确认 |
| 里程碑改为竖切、增加 M0 技术验证和版本发布线 | v1 前期没有可用 UI，也没有发布节点 |
| 正式定调为开源项目；AGPL/LGPL 组件只放在独立插件仓库，分别标注许可证 | §15 许可证隔离 |

---

## 1. 背景

本机现有 DB Browser for SQLite 3.13.1（C++/Qt 5.15.2，MPL-2.0 / GPL-3.0+ 双许可）。它适合浏览单个 SQLite 库，但缺少多格式工作区、只读证据模型、显示过滤器、字节搜索、偏移反查和 App 语义层。DB Browser 默认以读写方式打开，只读需要手动选择。

结论：新建工程，**只参考** DB Browser 的交互经验，**不复制其代码**（避免 MPL/GPL 义务）。

---

## 2. 目标、非目标与版本发布线

### 2.1 目标

- 打开常见取证数据库类文件，原件零写入；工具无法保证的部分（atime 等）明确说明。
- 大表浏览流畅：虚拟滚动、keyset 分页、所有长任务可取消。
- 显示过滤器 + 字节搜索 + 偏移反查，把语义层和原始字节联系起来。
- 通过语义配置和插件覆盖微信、QQ、WhatsApp、Safari、iCloud 等常见取证应用。
- UI 可整体替换，核心不受影响。
- 核心依赖保持跨平台，便于移植到 Linux。

### 2.2 非目标

- 不做案件管理、时间线重建、实体关系图、报告生成、证据链管理。（**导出不属于报告**，在范围内。）
- 不解析磁盘镜像（E01/raw）和整机备份包（iTunes 备份、Android ab/tar）；输入只是已经提取出来的文件或文件夹。
- 不在核心内实现密钥获取或破解；密钥推导由辅助插件提供（§6.4）。
- 不实现数据编辑；只保留接口能力标记。
- 不承诺「任何 .db 都能解析」。

### 2.3 版本发布线

| 版本 | 内容 | 对应里程碑 |
|---|---|---|
| **v0.1 可用查看器** | 证据入口/工作副本/复核；SQLite（主库 / 主库+WAL 两种视图）；plist（XML/binary）；Hex 视图；字节搜索（文本/Hex/通配符）；显示过滤器；时间戳解码 + 时区；导出 CSV/JSON；会话日志；中文 UI（文案抽离，预留多语言包）；极简调试 CLI | M0–M3 |
| **v0.2 取证增强** | SQLCipher；声明式语义配置 + 首批 Profile；只读 SQL 控制台；偏移反查（页→表→行）+ 空闲区域高亮；BLOB 解码链；GB18030/Big5/Shift-JIS；文件夹 Source 组（ATTACH）；Agent 友好 CLI 初版（`open/schema/query/export --json`） | M4–M5 |
| **v0.3 扩展** | 插件宿主 + Python/Rust 插件模板；微信/QQ 密钥推导辅助插件；首个格式插件（LevelDB）；离线翻译；完整 Agent CLI（含搜索/插件调用，预留后续 MCP 薄壳可能）；多语言包/插件支持 | M6 |
| **v0.4+** | 已删除记录解析恢复（freelist/freeblock/WAL 旧帧）；ESE、Berkeley DB、Realm 等格式插件；UI 美化重做；Linux 打包 | M7+ |

---

## 3. 用户与场景

### 3.1 用户

面向取证分析人员、CTF / 取证竞赛选手与安全研究者的开源单机工具，不做多人在线协作平台。

### 3.2 首批目标应用与文件（待样本验证）

| 应用 | 平台 | 常见文件 | 要点 |
|---|---|---|---|
| Safari | iOS / macOS | `History.db`、`Bookmarks.db`/`Bookmarks.plist`、`Downloads.plist`、`CloudTabs.db`、`BrowserState.db` | 时间为 Cocoa 纪元（2001-01-01）浮点秒 |
| WhatsApp | Android | `msgstore.db`、`wa.db`（联系人） | 消息与联系人分在两个库，需要 ATTACH；`.crypt14/15` 备份需要密钥文件，归入辅助插件 |
| WhatsApp | iOS | `ChatStorage.sqlite`、`ContactsV2.sqlite` | CoreData 风格表（`Z` 前缀），Cocoa 时间 |
| 微信 | Android | `EnMicroMsg.db`、`WxFileIndex.db` | SQLCipher（WCDB），需要用户提供 key/参数 |
| 微信 | iOS / PC | `MM.sqlite`、`message_*.sqlite`；PC 端 `MSG*.db`、`MicroMsg.db` | 不同版本加密方式差异大，按版本出 Profile |
| QQ / NTQQ | Android / PC | `nt_msg.db` 等 | 可能有自定义文件头 + SQLCipher（需实测） |
| iCloud / Apple 生态 | iOS / macOS | `CloudTabs.db`、`client.db`/`server.db`（iCloud Drive）、`Photos.sqlite`、`NoteStore.sqlite` | 备忘录正文为 gzip + protobuf 的 BLOB，是 BLOB 解码链的典型样例 |

### 3.3 典型场景

1. 打开 Safari `History.db`，过滤某个时间段内访问过的某个域名，时间按 UTC+8 显示，并能查看原始浮点值。
2. 打开 WhatsApp Android 文件夹，语义 Profile 把 `msgstore.db` 和 `wa.db` 关联起来，按联系人名过滤消息，导出 CSV。
3. 用插件按 IMEI + uin 推导出微信 key，填入 SQLCipher 参数，打开 `EnMicroMsg.db`。
4. 在原始文件中搜索 UTF-16LE / GBK 字符串，命中反查到「表 `message`、rowid 1234」或「freelist 页 87」。
5. 打开 `NoteStore.sqlite`，在检查器里沿 gzip → protobuf 逐层展开备忘录正文。
6. 多个检材标签页之间切换，各自的过滤条件、滚动位置和视图都保留。

---

## 4. 证据入口与只读模型（v0.1）

### 4.1 打开流程

```text
用户选择文件/文件夹
  → 证据入口：登记路径、大小、mtime；后台异步计算 SHA-256（不阻塞打开）
  → 复制到工作副本目录（主库 + -wal + -shm + -journal 同组复制）
  → 副本哈希与原件对比，结果写入会话日志
  → 格式嗅探（读取副本文件头）
  → 解析器/插件只接触副本
关闭 Source 时：重新校验原件 mtime（可选再算哈希），不一致就告警并记录
```

- **工作副本定义**：在打开用户选中的数据库前，工具先将原始文件及同名配套文件（`-wal`、`-shm`、`-journal`）完整复制到独立的工作副本目录；后续所有 SQLite 打开、WAL 合并与外部插件读取全部仅针对副本进行，全程不触碰原件。
- **工作副本目录**：默认使用跨平台标准用户数据目录（Windows `%LOCALAPPDATA%\ForensicDBViewer\work\`，Linux `$XDG_DATA_HOME/forensic-db-viewer/work/`），按 `<source-sha256 前 16 位>/` 组织，支持用户在设置中**自选目录**。单文件超过 **2 GB**（阈值可配置）时复制前先提示确认，或切换零复制模式。
- 提供「零复制模式」：文件在只读介质上、用户明确选择时，直接以 `immutable=1` 打开原件，UI 上明显标注「仅主库视图，未包含 WAL」（需实测 immutable 对 WAL 的具体行为）。
- 工具保证不了的事写进文档：读取可能更新访问时间（atime，取决于 NTFS 设置）。真正的保护手段是工作副本或只读介质。

### 4.2 SQLite 视图模式

| 模式 | 说明 | 默认 |
|---|---|---|
| 主库 + WAL | 副本完整组，按 SQLite 正常语义合并 WAL | 是 |
| 仅主库 | 副本中不带 `-wal`，看到的是最近一次 checkpoint 的状态 | 否 |
| WAL 帧列表（v0.2） | 列出 WAL 中的帧，含帧号、页号、salt、是否已提交，可以在 Hex 中查看 | 否 |

状态栏始终显示当前模式。两种模式下结果不同时，这本身就是取证线索。

### 4.3 SQLite 连接安全加固

所有核心 SQLite 连接统一设置（具体 API 在 M0 实测确认）：

- `SQLITE_OPEN_READONLY`，加 `PRAGMA query_only=ON`
- `PRAGMA trusted_schema=OFF`，`SQLITE_DBCONFIG_DEFENSIVE=1`
- 禁止 `load_extension`
- authorizer：只放行读类操作
- progress handler：实现超时与取消（配合 `sqlite3_interrupt`）
- 内存/结果集上限，防止恶意递归视图造成 DoS

---

## 5. 功能需求

### 5.1 工作区与标签页（v0.1）

- 打开单个文件或文件夹。文件夹作为「Source 组」打开，组内文件分别嗅探；v0.2 起语义 Profile 可以 ATTACH 组内多个库。
- 格式嗅探：SQLite 文件头、SQLCipher（文件头不可读时提示「可能是加密 SQLite」）、XML/binary plist、插件声明的魔数；都不匹配时退到 Hex/文本视图。
- 标签页分两级：Source 标签 → Dataset 子标签。每个标签保存视图、过滤条件、滚动位置、列宽、排序、后台任务状态。
- 状态栏：路径、格式、大小、哈希（计算中/完成）、视图模式、时区、只读标识。
- 最近打开记录（存在侧车，不写检材）。

### 5.2 数据视图（v0.1）

- **表格**：虚拟滚动；keyset 分页（按 rowid 或排序键游标），`WITHOUT ROWID` 表和视图走单独策略；异步统计行数，先显示估算值；按任意列排序时显示进度、可取消。
- **树**：plist、key-value、解码结果；懒展开。
- **检查器**（右侧）：存储类型（SQLite 实际存储类型与声明类型分开显示）、长度、原始值、解码值、Hex。
- **Hex**：虚拟化显示；跳转到偏移、选区、复制 Hex/文本；联动字节搜索高亮；v0.2 起叠加页面边界和区域类型着色。

### 5.3 时间戳解码（v0.1）

- 支持的纪元：Unix 秒/毫秒/微秒/纳秒、Cocoa/Mac Absolute（2001，含浮点秒）、WebKit/Chrome（1601 微秒）、Windows FILETIME（1601，100 纳秒）、.NET ticks、HFS+（1904）、GPS 时间（v0.2）。
- 字段的时间语义有三个来源，优先级从高到低：语义 Profile 声明 > 用户在列头手动指定 > 按数值范围自动猜测（自动猜测只作为建议，需要用户确认后才应用到整列）。
- **显示时区默认 UTC+8**，可以全局切换，也可以按标签页单独切换；列值旁标注时区。
- **始终可以查看原始值**：单元格悬停或检查器中同时显示原始数值和多种纪元下的候选解码结果；列头可以切换「原始 / 解码」。
- 导出时同时导出原始值和解码值，并写明时区。
- 过滤器中的时间字面量按当前显示时区解释，也支持显式写偏移，例如 `2025-01-01T00:00:00+08:00`。

### 5.4 显示过滤器 DSL（v0.1）

- 字段：v1 使用短字段名；列名含空格、中文或保留字时用反引号，例如 `` `send time` ``。
- 运算符：`&&`/`and`、`||`/`or`、`!`/`not`、括号；`==`/`eq`、`!=`/`ne`、`<`、`<=`、`>`、`>=`。
- 文本：`contains`、`starts_with`、`ends_with`、`matches`（Rust `regex` 语法）。**默认区分大小写**，忽略大小写用 `icontains` 或 `(?i)`。
- 集合 `in {..}`；空值 `is null` / `is not null`（全文统一使用这种写法，不再用 `is_null()`）。
- 函数：`len()`、`lower()`、`upper()`、`ts()`（按字段的时间语义转换），后续再扩展。
- 类型语义：**严格类型**。值的实际存储类型与字面量类型不匹配时，该行比较结果为 false，并在状态栏提示「N 行类型不匹配」。允许显式转换，例如 `int(x)`、`text(x)`。
- 执行：AST → Schema 校验 → 能下推的部分编译成参数化 `WHERE`（`matches` 通过注册的 Rust regex 函数实现；`contains` 用 `instr()`，不用 `LIKE`，避免 SQLite LIKE 只对 ASCII 忽略大小写带来的语义差异）→ 不能下推的部分由核心流式求值。Field 上标注 `pushdown: bool`。
- 一致性保证：建立**差分测试集**，同一表达式分别走下推和流式求值，结果必须完全一致。
- UI：语法高亮、错误位置波浪线、字段自动补全、过滤历史、保存过滤器、Esc 取消、命中数异步更新。

示例：

```text
from contains "Alice" and ts(timestamp) >= 2025-01-01 and body matches "(?i)转账|密码"
message_type in {"text", "image"} and media_path is not null
```

### 5.5 字节搜索（v0.1，部分 v0.2）

- 模式：文本、Hex、Hex 通配符 `??`，可选字节正则（**必须设最大匹配长度**，默认 4 KB，可调）。
- 编码：v0.1 支持 UTF-8 / ASCII / UTF-16LE / UTF-16BE / Latin-1；v0.2 增加 GB18030 / Big5 / Shift-JIS（`encoding_rs`）。支持多编码同时搜索，结果中标注命中编码。
- 大小写：只对 ASCII 范围做大小写折叠，文档注明这一限制。
- 范围：当前 Raw 文件 / 当前 BLOB / 当前列全部 BLOB（v0.2）/ WAL 文件。
- **逻辑搜索**（v0.2）：遍历指定表和列的值进行搜索，用来补上 Raw 搜索的盲区——长文本落在溢出页时，原始字节会被页头切断。UI 上说明两种搜索的区别。
- 执行：分块并行，块与块之间重叠「最大匹配长度 − 1」字节；默认用分块 `pread`，mmap 只作为可选优化（网络盘或可移动介质上，文件被截断时 mmap 读取可能导致进程崩溃）；可取消、有进度；命中结果分页返回。

### 5.6 偏移反查与空闲区域（v0.2）

- 偏移 → 页号 → 页类型（表内部页/叶子页、索引页、溢出页、freelist 主干/叶子页、指针映射页、未分配）→ 所属 B-tree 的表名 → 叶子页内的 cell → rowid。
- Hex 视图按区域类型着色：freelist、freeblock、页内未分配区域、WAL 中已被覆盖的旧帧。
- 字节搜索结果增加「区域」列（活跃记录 / 空闲区 / 溢出页 / WAL 旧帧）。
- 解析恢复已删除记录放在 v0.4+，本版本只做到定位和高亮。

### 5.7 导出（v0.1）

- 导出当前过滤结果或选中的行；格式为 CSV（UTF-8 BOM，兼容 Excel）和 JSON Lines。
- 来源信息头（CSV 写在附带的 `.meta.json` 中，JSON 写在首行）：原件路径、SHA-256、视图模式、Dataset、过滤表达式、排序、时区、导出时间、工具版本、行数。
- 时间字段同时导出原始值和解码值；BLOB 默认导出为 Hex，可选 base64 或跳过。
- 每次导出都写入会话日志。

### 5.8 会话日志（v0.1）

- 追加写入 JSONL 文件，存放在侧车目录。记录：打开（路径、大小、mtime、哈希）、副本创建与校验、视图模式切换、过滤表达式、SQL 控制台语句（v0.2）、导出、关闭时的复核结果、告警。
- UI 提供「查看本次会话日志」和「导出会话日志」。

### 5.9 只读 SQL 控制台（v0.2）

- 在一个标签页中执行 SELECT 语句，用于 JOIN、聚合、CTE 等过滤器无法表达的查询。
- 复用 §4.3 的安全加固（authorizer 只放行读操作）；结果复用表格视图，可以继续用过滤器筛选，也可以导出。
- 语句历史保存在侧车。

### 5.10 BLOB 解码链（v0.2）

- 在检查器中自动嗅探 BLOB 类型：bplist / NSKeyedArchiver、protobuf（无 schema 的原始解码）、zlib/gzip/deflate、JSON、常见图片（只显示缩略图预览）、嵌套 SQLite 文件头。
- 支持逐层下钻（比如 gzip → protobuf → 字段 3 → 文本），每一层都可以查看 Hex。
- 解码器可以扩展：内置一部分，其余通过解码器插件提供（§6.3）。

### 5.11 SQLCipher（v0.2）

- 并入内置 SQLite 适配器（rusqlite `bundled-sqlcipher` 特性，Windows/Linux 构建需实测）。
- 打开参数：口令或原始 key（hex）、`cipher_compatibility` 1–4、`kdf_iter`、`cipher_page_size`、HMAC/KDF 算法、明文头大小（WCDB/NTQQ 类变体）。
- 语义 Profile 可以预设参数模板（如「微信 Android 旧版」），key 由用户输入或从辅助插件获取。
- **key 默认不落盘**；用户选择记住时，存到侧车并提示风险。

### 5.12 翻译（v0.3）

沿用 v1 §4.5、§10 的设计，补充：

- Argos 由用户自行在本机安装（Python 环境），工具只负责调用，不打包。
- 语言检测需要额外依赖（如 lingua、fastText-lid），Argos 本身不带。
- 默认目标语言为中文。
- 翻译缓存中含有检材明文，存放在侧车目录，支持「按 Source 一键清理」。
- OpenAI 兼容 provider 只配置 `base_url` / `model` / `api_key`，不写死任何默认地址和模型名。

### 5.13 写入能力预留

保留 `Capabilities` 标记和接口命名空间，不实现编辑功能。将来如果实现，只能修改用户明确创建的工作副本。

### 5.14 界面语言与国际化

- 首版仅提供中文界面，但所有 UI 文案统一抽离至 `ui/locales/zh-CN.json`，禁止硬编码在组件中。
- 其他语言在 v0.3+ 作为独立语言包或插件加载，核心与业务组件无需改动。

---

## 6. 扩展体系

| 类型 | 形态 | 运行位置 | 典型用途 | 版本 |
|---|---|---|---|---|
| 语义配置（Semantic Profile） | 声明式 TOML/YAML + SQL | 核心内执行 | 微信/WhatsApp/Safari/iCloud 的表关联、字段语义、时间纪元 | v0.2 |
| 格式插件 | 独立进程 | 子进程 | LevelDB、Realm、ESE、Berkeley DB | v0.3+ |
| 解码器插件 | 独立进程 | 子进程 | bytes → 树（专有 BLOB 格式） | v0.3+ |
| 辅助插件 | 独立进程 | 子进程 | 微信/QQ 密钥推导、WhatsApp crypt 备份解密 | v0.3 |

### 6.1 语义配置

```toml
id = "whatsapp.android.msgstore"
version = "1"
[match]
files = ["msgstore.db", "wa.db?"]          # ? 表示可选
tables = ["message", "jid", "chat"]
[[datasets]]
name = "messages"
sql = """SELECT m._id, j.raw_string AS sender, m.text_data AS body, m.timestamp
         FROM message m LEFT JOIN jid j ON ... """
[datasets.fields]
timestamp = { semantic = "unix_ms" }
body = { translatable = true }
```

- 由核心执行，天然只读，能下推，能过滤。表名和字段仅为示意，待样本验证。
- 匹配时按 schema 特征（表名、列名、`user_version`）选择 Profile 版本；匹配失败时退回原始表视图，原始表入口始终保留。
- Profile 文件放在用户配置目录，**不从检材目录加载**。

### 6.2 插件协议（格式 / 解码器 / 辅助插件共用）

- 传输：stdio，JSON-RPC 2.0，**LSP 风格 `Content-Length` 分帧**；二进制数据先用 base64，M0 测吞吐，不够时引入二进制帧扩展。
- **插件不拿原件路径**：
  - 格式插件拿到的是工作副本路径（只读打开），或者使用核心提供的 `read_bytes(offset,len)` 回调；manifest 声明 `access = "copy_path" | "bytes_only"`。
  - `probe` 只接收核心读取的文件头前 N KB，不接收路径。
  - 目录型格式（LevelDB 等）拿到的是整个副本目录。
- 方法：`manifest`、`probe(header_bytes, filename)`、`open`、`list_datasets`、`get_schema`、`read_rows(cursor, page_size, filter_ast?)`、`get_tree`、`get_blob`、`decode(bytes)`（解码器）、`run(params)`（辅助）、`close`。
- 过滤下推：AST 的 JSON 格式定义在 `protocol/plugin.schema.json`。
- 进程模型：每个「插件 × Source」一个进程，空闲超时回收；每个调用都有超时；进程崩溃时把对应 Source 标记为不可用，其他标签页不受影响。
- 加载位置：只从用户配置的插件目录加载。首次加载某个插件时显示其 manifest 并要求确认。

### 6.3 解码器插件

输入 bytes 和上下文提示（字段名、Profile 给出的类型提示），输出树结构，接入 §5.10 的解码链。

### 6.4 辅助插件：密钥推导（v0.3）

- 首批：微信 Android（按公开资料，key 由 IMEI + uin 推导，待验证）、WhatsApp `.crypt14/15`（需要 key 文件）、QQ/NTQQ（按版本，待调研）。
- 输入：用户提供的参数（IMEI、uin、key 文件路径等）；输出：key 和 SQLCipher 参数模板，交给 §5.11 使用。
- 边界：只做「已知参数 → 推导」；**内存提取类功能不放进主仓**（理由见 §15.4）。
- 解密产物（例如解密后的 WhatsApp 备份）写到工作副本目录，并记录会话日志；原件不动。

---

## 7. 非功能需求

### 7.1 性能（假设值，M1 实测后冻结）

| 指标 | 假设目标 |
|---|---|
| 冷启动到可操作 | < 1.5 s |
| 1M 行表首屏 | < 300 ms |
| 翻页 / 跳到任意深度 | < 100 ms（keyset） |
| 下推过滤首屏 | < 500 ms（有索引）；无索引时显示进度 |
| 本地 NVMe 字节搜索 | > 1 GB/s |
| 取消响应 | < 200 ms |
| 内存峰值 | 不随文件大小线性增长 |

### 7.2 可靠性

- 文件损坏、格式异常、插件崩溃都不能导致主进程崩溃。核心中的解析代码禁止 panic 外泄，在边界统一 `catch_unwind` 并转换成错误。
- 所有长任务可取消、有超时。

### 7.3 安全与隐私

- 默认不联网。
- §4.3 SQLite 安全加固；插件和 Profile 只从用户目录加载。
- HTTP 适配器（如果启用）：只绑定 `127.0.0.1`，使用随机 token，校验 `Host`/`Origin`；SSE 的 token 通过 query 参数传递（`EventSource` 不能自定义请求头）。
- 侧车目录中含有检材衍生数据（副本、缓存、日志、key），支持按 Source 一键清理。
- Fuzz 对象：文件嗅探、plist、DSL、Hex 模式解析、WAL/页解析、插件协议解析。

### 7.4 可移植性

- 核心只用跨平台 crate；路径处理统一用 `std::path`/`camino`；不调用 Windows 专有 API（如 `esent.dll`）。
- Tauri 在 Linux 上使用 WebKitGTK，大表虚拟滚动的性能需要单独测试（v0.4）。
- 插件模板同时提供 Windows/Linux 启动方式。

---

## 8. 总体架构

```text
┌───────────────────────────────────────────────┐
│ UI（Tauri + React/TS，可整体替换）              │
└───────────────┬───────────────────────────────┘
                │ Tauri IPC：commands + Channel（二进制）
┌───────────────▼───────────────────────────────┐
│ tauri-adapter（薄层）     http-adapter（可选） cli │
├───────────────────────────────────────────────┤
│ core-service：Service trait（唯一契约）          │
│  Evidence / Workspace / Query / Filter /       │
│  ByteSearch / PageMap / Export / SessionLog /  │
│  Profile / PluginHost / Translation(v0.3)      │
├───────────────────────────────────────────────┤
│ format-sqlite(+sqlcipher)  format-plist  hex   │
└───────────────┬───────────────────────────────┘
                │ JSON-RPC stdio（只给副本 / 字节回调）
        格式 / 解码器 / 辅助插件进程（独立许可证）
```

- **契约**：Service trait 加 DTO 类型（通过 `specta` 或 `ts-rs` 生成 TS 类型，M0 选定）。M0 定义 DTO 时确保所有输出原生可序列化为干净的 JSON，便于后续 CLI 与外部脚本直接消费。HTTP 适配器启用时再从 DTO 生成 OpenAPI。
- 二进制数据（Hex、BLOB）走 Tauri `Channel` 或 raw response，不包进 JSON。
- 查询结果集有生命周期：创建时返回 `query_id`，按游标拉取，切换标签页时保留，超过 LRU 上限后释放。

### 8.1 Service 接口草案

| 分组 | 方法 |
|---|---|
| Evidence | `open(path, mode)`、`close(source)`、`verify(source)`、`hash_status(source)` |
| Workspace | `list_sources`、`list_datasets(source)`、`schema(source, dataset)`、`set_view_mode(source, mode)` |
| Query | `query(source, dataset, filter, sort) → query_id`、`fetch(query_id, cursor, n)`、`count(query_id)`、`cancel(query_id)` |
| Filter | `validate(expr, source, dataset)`、`fields(source, dataset)` |
| Raw | `raw_size(target)`、`raw_read(target, offset, len)`（target = source 文件 / wal / blob_ref） |
| Search | `byte_search(target, pattern) → search_id`、`hits(search_id, page)`、`cancel(search_id)` |
| PageMap（v0.2） | `locate(source, offset) → {page, kind, table, rowid?}`、`regions(source, range)` |
| Export | `export(query_id, format, options)` |
| SQL（v0.2） | `sql_query(source, sql) → query_id` |
| Decode（v0.2） | `decode_chain(blob_ref, path)` |
| Plugin（v0.3） | `list_plugins`、`run_helper(plugin, params)` |
| Session | `session_log(source?)`、`events`（进度/错误事件流） |

### 8.2 侧车目录

```text
<数据目录>/
  config.toml、profiles/、plugins/、locales/
  sources/<id>/copy/  sessions.jsonl  cache.sqlite（偏好/历史/翻译/可选的 key）
```

### 8.3 CLI 与 AI Agent 调用

- **M1（极简调试 CLI）**：提供基础命令行入口用于核心功能测试、回归验证和性能基准采集。
- **v0.2 / v0.3（Agent 友好 CLI）**：在同一个 `core-service` 库之上完善非交互子命令（如 `fdbv open`、`fdbv schema`、`fdbv query`、`fdbv search`、`fdbv export`、`fdbv locate`），统一支持 `--json` 结构化输出、确定性退出码与标准输入/输出管道，方便 AI Agent 直接作为工具链调用，无需操作图形界面。
- 未来如需与更多 Agent 宿主对接，可在同一 `core-service` 上套一层薄 MCP Server，无需重写核心逻辑。

---

## 9. 格式支持矩阵

| 层级 | 格式 | 版本 | 实现 |
|---|---|---|---|
| Tier 1 | SQLite（含 WAL/journal 处理）、plist、Raw Hex | v0.1 | 内置 |
| Tier 1.5 | SQLCipher（含 WCDB/NTQQ 变体参数） | v0.2 | 内置 |
| Tier 2 | 微信、QQ、WhatsApp、Safari、iCloud 语义配置；NSKeyedArchiver；BLOB 解码链 | v0.2 | Profile + 内置解码 |
| Tier 3 | LevelDB | v0.3 | 插件（MIT/BSD） |
| Tier 3 | Realm、RocksDB | v0.4+ | 插件 |
| Tier 3 | ESE/EDB（libesedb，LGPL） | v0.4+ | **独立插件，单独目录/仓库** |
| Tier 3 | Berkeley DB（AGPL） | v0.4+ | **独立插件，单独仓库**；优先评估自写只读解析器（§15.3） |

---

## 10. 仓库结构

```text
forensic-db-viewer/                              # 主仓：MIT OR Apache-2.0（本机开发目录：K:\jike\workplace\program\forensic-db-viewer\）
  docs/  protocol/（plugin.schema.json、profile.schema.json）
  core/crates/
    service/  evidence/  format-sqlite/  format-plist/  filter/
    byte-search/  pagemap/  decode/  export/  plugin-host/  translation/
    adapter-tauri/  adapter-http/  cli/
  ui/（src/、src-tauri/、locales/zh-CN.json）
  profiles/（首批语义配置）
  plugins/templates/（python、rust）
  plugins/leveldb/                 # 宽松许可证插件可以放在主仓
  tests/（fixtures：只放合成样本）  scripts/  AGENTS.md
  README.md  LICENSE-MIT  LICENSE-APACHE  NOTICE  THIRD_PARTY.md  CONTRIBUTING.md  SECURITY.md

forensic-db-plugins-copyleft/                    # 单独仓库：各自标注 LGPL/AGPL
  esedb/   bdb/
forensic-db-helpers/                              # 单独仓库：密钥推导等辅助插件
```

规则：主仓的 `Cargo.toml`/`package.json` **不得依赖**任何 GPL/LGPL/AGPL 组件，由 `cargo-deny` 在 CI 中强制检查。

---

## 11. 里程碑（竖切）

| 里程碑 | 内容 | 退出标准 |
|---|---|---|
| **M0 契约与技术验证** | 本文档定稿；Service trait 与 DTO 初版（确保原生 JSON 友好）；DSL 语法和测试样例；`cargo-deny` 开源许可证检查基线；**技术验证**：① SQLite ro/WAL/immutable/-shm 行为实测 ② rusqlite + SQLCipher 在 Windows 和 WSL 上构建 ③ Tauri Channel 二进制吞吐 ④ 1M 行 keyset 分页耗时 ⑤ `specta`/`ts-rs` 选型；合成 fixture 生成脚本 | 技术验证结论写入 `docs/spikes.md`，无阻塞项 |
| **M1 打开与浏览（带 UI）** | 证据入口/副本/复核、会话日志；SQLite 两种视图；plist；表格/树/Hex；中文最小 Tauri 窗口（文案抽离至 `zh-CN.json`）+ 极简调试 CLI | 能在 UI 中打开 → 浏览 → 看 Hex；原件哈希和 mtime 不变 |
| **M2 过滤与时间** | DSL 全链路 + 下推 + 差分测试；时间戳解码 + 时区；取消/进度 | v0.1 过滤示例全部通过；差分测试零差异 |
| **M3 搜索与导出 → 发布 v0.1** | 字节搜索 v1；导出；状态栏/快捷键；性能基准 | 完成 §12.2 中 v0.1 的验收场景 |
| **M4 SQLCipher 与语义** | SQLCipher；Profile 引擎 + Safari/WhatsApp 首批 Profile；文件夹 Source 组；SQL 控制台 | 用合成的加密样本和 Profile 样本打开、过滤、导出 |
| **M5 取证增强 → 发布 v0.2** | 偏移反查/区域着色；WAL 帧列表；BLOB 解码链；多编码；微信/iCloud Profile；Agent 友好 CLI 初版（`--json` 子命令） | 完成 v0.2 验收场景 |
| **M6 插件与翻译 → 发布 v0.3** | 插件宿主 + 模板；密钥推导辅助插件；LevelDB 插件；翻译；完整 Agent CLI；多语言包/插件支持 | 插件崩溃隔离测试通过；插件不接触原件（有测试证明） |
| **M7+** | 已删除记录恢复；copyleft 格式插件；UI 美化重做；Linux 打包 | 按需 |

工期估算在 M0 结束后根据技术验证结果给出。

---

## 12. 测试与验收

### 12.1 测试类型

- 单元测试：DSL、类型规则、时间纪元换算（含边界值和时区）、编码、字节搜索分块边界、页解析。
- 差分测试：过滤下推 vs 流式求值。
- 只读测试：每个集成测试前后比对原件 SHA-256 和 mtime；插件测试中额外断言插件进程从未打开原件路径（通过把原件放在无读权限的目录或监控文件访问来验证，M0 选定方法）。
- 一致性测试：插件协议。
- Fuzz：`cargo-fuzz` 在 WSL 中运行（Windows 支持有限，需实测）。
- 基准：固定机器、固定的合成文件，记录趋势。
- **样本规则**：仓库内 `tests/fixtures/` 只放由脚本生成的合成样本；真实或比赛检材（例如开发者本机的 25/26 美亚杯检材）仅用于本地只读验证，通过 `.gitignore` 忽略的本地配置引用，**严禁提交进仓库**。

### 12.2 验收场景

| 版本 | 场景 |
|---|---|
| v0.1 | 1M 行表流畅浏览；过滤结果正确、语法错误有定位；UTF-16LE/Hex 通配符搜索跳转偏移正确；XML/binary plist 树；时间戳 UTC+8 显示、可切换时区、可看原始值；导出带来源信息头；多标签页状态保留；会话日志完整；原件全程未修改 |
| v0.2 | 输入 key 打开 SQLCipher 样本；Safari/WhatsApp Profile 正确关联；SQL 控制台禁止写操作；搜索命中反查到表和 rowid / 空闲区；gzip→protobuf 逐层解码 |
| v0.3 | 辅助插件推导出的 key 能打开样本；插件崩溃不影响其他标签页；离线翻译可用 |

---

## 13. 风险与应对

| 风险 | 应对 |
|---|---|
| 范围膨胀 | 版本发布线 + Tier；每个版本只收验收表里列出的内容 |
| App 版本差异导致 schema 变化 | Profile 按 schema 特征匹配版本；原始表视图始终可用 |
| SQLite 只读行为与预期不符 | M0 实测；默认走工作副本 |
| 恶意检材 | §4.3 安全加固 + fuzz |
| 大表/大文件性能 | keyset、下推、分块、取消、基准 |
| Rust 开发效率（执行端模型） | crate 拆小，先用 CLI 验证，测试驱动；Service trait 不变 |
| 许可证污染 | 分仓 + `cargo-deny` + THIRD_PARTY.md |
| 密钥推导功能的合规与敏感性 | 单独仓库；只做已知参数推导；开源前单独评估（§15.4） |
| 工作副本占满磁盘 | 复制前检查剩余空间并按阈值提示；支持一键清理 |

---

## 14. 开发协作

| 角色 | 职责 |
|---|---|
| 用户 | 需求确认、验收、提供样本 |
| Antigravity | 架构与契约、每个 crate 的技术规格 Prompt、技术验证结论研判、交叉验收、文档 |
| OpenCode CLI（模型以全局规则为准：`opencode-go/deepseek-v4.1-flash`，v1 中写的「DeepSeek flash 1214」统一为此写法） | 按规格实现 crate/UI、编写测试、跑基准 |
| 其他前端模型（可选） | v0.4 的 UI 美化重做，必须遵守 Service 契约 |

- 每个规格 Prompt 都要写明：输入输出契约、可写目录白名单、验收命令、禁止事项。
- 仓库维护 `AGENTS.md`：架构边界、许可证规则、只读规则、测试命令。

---

## 15. 许可证与合规

### 15.1 前提与项目定位

- 已正式确定作为**非商业开源项目**推进（主仓采用 `MIT OR Apache-2.0` 双许可，copyleft 插件分仓隔离）。
- 关键事实：GPL/LGPL/AGPL 的义务由**分发**（AGPL 还包括通过网络提供服务）触发，跟是否商业无关；既然选择开源分发，从第一天就严格按 §15.2 的隔离方案与 §15.5 的发布前卫生检查执行。

### 15.2 隔离方案（两种用途都适用）

1. 主仓（核心 + UI + 宽松许可证插件）只使用 MIT/Apache/BSD/Zlib/Unlicense 类依赖，主仓采用 `MIT OR Apache-2.0` 双许可（Rust 生态惯例）。
2. libesedb（LGPL-3.0+）和 Berkeley DB（AGPL-3.0）只出现在**单独仓库**的插件中。插件本身按其依赖采用兼容许可证（ESE 插件可以用 LGPL 或 MIT+动态链接；BDB 插件必须用 AGPL-3.0）。
3. 主程序没有任何插件时功能完整，插件只扩展格式支持（可降级）；通过进程间 JSON-RPC 通信，不链接插件代码。
4. 发布安装包时不预装 copyleft 插件，由用户自行下载；或者预装时附上完整源码获取方式和许可证文本。
5. `THIRD_PARTY.md` / `NOTICE` 如实列出依赖和许可证；`cargo-deny` 和 `license-checker` 在 CI 中拦截不合规依赖。

### 15.3 对外部建议（截图中的三条）的复核

| 截图中的说法 | 复核结论 |
|---|---|
| 可降级 + 独立进程 → 不构成整体作品 | 方向正确，这也是 FSF 认可的判断因素之一（独立进程、通过管道/命令行通信，一般视为聚合而非衍生）。但 FSF 也说明，如果通信的是复杂的内部数据结构，仍可能被认定为一个整体，存在灰色地带。本方案通过「公开协议 + 可降级」把风险压到较低水平 |
| 插件独立进程，LGPL 静态链接的重链接义务不会触发 | **不准确**。重链接义务针对的是**插件可执行文件本身**：如果 ESE 插件静态链接 libesedb 并对外分发，插件仍需允许用户重新链接（提供目标文件或源码）。独立进程只能保护主程序，保护不了插件。插件开源或动态链接即可满足要求 |
| 你本来就打算开源，AGPL 对你没有损失 | 已确定开源，但 **BDB 插件本身仍必须用 AGPL-3.0 独立发布**，不能用 MIT。主仓采用 `MIT OR Apache-2.0` 不受影响 |
| 比赛 / 学习用途、非商业，所以风险低 | 许可证义务与是否商业**无关**，只看是否分发。不分发时确实没有义务；一旦公开发布，就按 15.2 执行 |
| 在 README/NOTICE 中写明使用了 BDB 和 libesedb | 正确，应当这样做 |

补充注意事项：

- **Berkeley DB 5.x 并不是宽松许可证**：Sleepycat 许可证同样要求分发时公开使用它的程序的源码（属于 copyleft 性质）。v1 评审报告中「用旧版 5.x 规避」的说法应撤回。**优先方案是用 Rust 自写一个只读的 BDB 页格式解析器**（hash/btree 页结构有公开资料，可行性在 v0.4 前调研），这样就能完全不依赖 Oracle 代码。
- **ESE 的替代品**：Windows 的 `esent.dll` 只能在 Windows 上用（破坏 Linux 可移植性），而且引擎可能尝试重放日志、改写文件（需实测），不采用。`dissect.esedb`（Python）的许可证待查（未验证，可能同样是 copyleft）。结论：继续用 libesedb 独立插件，或者以后自写解析器。
- **SQLCipher / OpenSSL**：分发时保留 SQLCipher 的 BSD 风格版权声明；OpenSSL 3.x 是 Apache-2.0，保留 NOTICE。
- **Argos 语言模型包**：各模型的许可证不同（未验证，部分可能是 CC-BY-SA），不随应用分发，由用户自行安装。
- **DB Browser**：只参考交互，不复制代码、图标和文案。
- **商标**：插件和 Profile 命名可以用「微信/WhatsApp/Safari」作为描述性用语，但不使用它们的 logo，也不暗示官方关联。
- **样本数据**：真实聊天记录和账号信息涉及他人隐私，绝不进仓库；合成样本里的人名、号码也要使用虚构值。
- **字体与图标**：UI 使用的字体和图标集需要是 OFL/MIT 等可再分发的许可证。

### 15.4 密钥推导插件的额外注意

- 只做「用户提供已知参数 → 推导 key」，以及按公开格式解密用户自己提供的备份。
- 内存提取 key 这类功能（PC 微信/QQ）**不放进主仓和辅助插件仓的公开版本**。此类开源项目历史上有过因合规压力停更或删库的情况（具体案例未验证）。如果自用确实需要，就作为本地私有脚本，不发布。
- README 中写明：仅用于有合法授权的取证、CTF 和研究场景。

### 15.5 开源发布前卫生检查

- 源码、脚本和文档中不得硬编码个人本地路径或盘符（如 `C:\Users\...`、`K:\...`）。
- 仓库历史和配置中不得包含真实检材、密钥、个人测试路径；本地检材映射统一放在 `.gitignore` 忽略文件中。
- CI 中运行 `cargo-deny` 与 `license-checker`，拦截未声明或 copyleft 依赖进入主仓。

---

## 16. 定稿确认与 M0 准备

| 事项 | 当前状态 |
|---|---|
| 项目性质与许可证 | 已确定：开源项目（主仓 `MIT OR Apache-2.0`，copyleft 插件分仓隔离） |
| 核心通信与架构 | 已确定：Rust 库 + Tauri IPC 为主，HTTP 可选；DTO 原生 JSON 友好，预留 Agent CLI |
| 工作副本目录与阈值 | 已确定：默认跨平台标准数据目录、支持设置中自选目录；单文件超 2 GB 先提示再复制 |
| UI 界面语言 | 已确定：首版中文（文案抽离至 `zh-CN.json`），其他语言后续以语言包/插件扩展 |
| 本地验证样本 | 已确定：开发者本机的 25/26 美亚杯检材仅用于本地验证，不入库；仓库仅放合成样本 |
| 工期估算 | 待定：M0 结束后根据 5 项技术验证的实测结果给出 |

---

## 附录 A：术语

- **Source / Source 组**：打开的文件 / 文件夹。
- **工作副本**：原件的只读复制，所有解析都在副本上进行。
- **Dataset**：Source 内可浏览的数据集合（表、视图、plist 根、Profile 数据集、插件数据集）。
- **语义配置（Profile）**：声明式的 App 语义映射（SQL + 字段语义）。
- **Display Filter**：作用于逻辑字段的过滤表达式。
- **Byte Search / 逻辑搜索**：分别作用于原始字节 / 字段值。
- **偏移反查**：原始偏移 → 页 → 表 → 行。
- **侧车目录**：存放副本、缓存、日志和配置，从不写入原件。
