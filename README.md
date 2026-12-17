# ForensicDB Viewer

本地、**只读**、可扩展的取证数据库类文件查看器（开源项目，主仓采用 `MIT OR Apache-2.0` 双许可，由 `cargo-deny` 强约束禁用 GPL/LGPL/AGPL 依赖）。

采用 **Electron + `napi-rs` + Rust Core** 架构，本体聚焦**单文件/单数据库只读查看**，通过统一 `Record` 模型与独立进程 JSON-RPC 2.0 插件体系支持同软件多库关联、时间线聚合与许可证隔离格式扩展。

---

## 当前状态（v0.3.2 — 复审安全加固、真异步搜索、流式导出与 SQLCipher 闭环）

- **分层只读与异步 SHA-256 导出门禁**：默认只读句柄 / `memmap2` 流式读取，SQLite「主库 + WAL」视图使用受控工作副本保护原件零写入；后台异步计算 SHA-256 并在校验完成前门禁导出；关键操作记录至 `sessions.jsonl`。
- **3 阶段格式探测管线（不依赖扩展名）**：魔数匹配 → 头部校验 → 启发式与高熵加密检测（疑似 SQLCipher / 加密 MMKV / 加密 Realm 明确提示），附带中文格式元信息。
- **内置格式解析器（MIT / Apache-2.0 / BSD）**：
  - **SQLite（双层架构）**：加固只读 `rusqlite` 高层查询（keyset 分页、双视图切换、只读 SQL 控制台、预留 SQLCipher 参数化打开）+ 纯 Rust 低层页/B-Tree/Freelist/WAL 读取、偏移反查与删除/未分配记录残留扫描；
  - **Apple plist**（XML / `bplist00` 树视图与扁平表）；
  - **LevelDB**（SSTable / Snappy / 删除 Tombstone 标记）；
  - **腾讯 MMKV**（支持 `ff ff ff 07` 现代布局与 `.crc` 配套，保留最新与历史覆盖值）；
  - **Protobuf**（无 Schema wire 解析 + `gzip`/`zlib`/`bplist00`/`json`/`base64`/`protobuf`/`utf8` BLOB 逐层解码链）；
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
- `core/crates/napi-bridge/`：`napi-rs` 原生 Node/Electron 异步扩展（`.node`）
- `desktop/`：Electron 35 主进程、Preload 安全桥、React + TypeScript + Vite 前端与 Windows 打包配置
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

### 2. 编译 `napi-rs` 原生扩展与 Electron 桌面端

```powershell
# 编译 Rust 原生扩展并复制到 desktop/native/
cargo build --release --manifest-path core/crates/napi-bridge/Cargo.toml
Copy-Item -Force core\crates\napi-bridge\target\release\forensic_db_napi.dll desktop\native\forensic-db-napi.node

# 构建前端并打包 Windows 免安装双击版 (.exe)
cd desktop
npm.cmd install
npm.cmd run pack:dir
```

打包产物位于 `desktop/release/win-unpacked/ForensicDB Viewer.exe`，可直接双击运行。

- **已知边界说明**：
  - 删除恢复（`recover_deleted_report`）扫描主库 B-Tree 未分配间隙、freeblock、freelist trunk/leaf 以及**已被后续帧覆盖的历史 WAL 旧帧**（live 最新 WAL 帧不会被误标为删除），输出页数/帧数与截断元数据。
  - 完整桌面翻译 UI、侧车缓存与 OpenAI/Strata 兼容 provider 规划在后续版本；当前仅提供加固的本地 `argos-translate` CLI 后端（stdin 传参 + 超时 kill）。
  - Windows 本地源码编译启用 `sqlcipher` feature 需先安装 Perl 与 NASM（GitHub Actions Release 流水线已自动配置）。

---

## 许可证与合规声明

- 主仓库采用 `MIT OR Apache-2.0` 双许可，主仓不引入任何 `GPL`/`LGPL`/`AGPL` 依赖（由 `deny.toml` 与 `cargo-deny` 强约束）。
- 本工具仅用于有合法授权的电子数据取证、安全研究与竞赛场景。
