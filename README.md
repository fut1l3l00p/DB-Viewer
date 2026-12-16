# ForensicDB Viewer

本地、**只读**、可扩展的取证数据库类文件查看器（开源项目，主仓采用 `MIT OR Apache-2.0` 双许可）。

面向 Android / iOS / macOS / Windows / Linux 取证中常见的 SQLite、plist 及原始二进制文件，聚焦**证据原件零修改、快速分页浏览、显示过滤、时间戳多纪元解码、原始字节搜索与带来源信息头的导出**。

---

## 当前状态：v0.1.0（M0–M3 已完成）

- **证据入口与只读保障**：打开文件时登记原件大小与 mtime、后台异步计算 SHA-256，并将主库与同名 `-wal`/`-shm`/`-journal` 同组复制到独立工作副本目录后解析；支持零复制模式（`?immutable=1`，仅主库视图）；关闭或手动校验时复核原件；所有关键操作追加记录至 `sessions.jsonl`。
- **SQLite 双视图与安全加固**：支持「主库 + WAL」与「仅主库」视图切换；统一启用 `SQLITE_OPEN_READONLY`、`PRAGMA query_only=ON`、`PRAGMA trusted_schema=OFF`、`SQLITE_DBCONFIG_DEFENSIVE=1`、只读 authorizer 与进度/中断取消；采用 keyset 分页（1M 行表任意深度 `< 1 ms`）。
- **Plist 与 Hex 视图**：内置 XML / binary `bplist` 树视图与扁平表视图；未知格式自动降级为 Hex 视图；Tauri 端原始字节与 BLOB 通过二进制 `ipc::Response` 传输（无 base64 膨胀）。
- **显示过滤器 DSL 与多纪元时间戳**：支持类 Wireshark 字段级过滤表达式（`&&`/`||`/`!`、比较、`contains`/`icontains`/`starts_with`/`ends_with`/`matches`、`in {..}`、`is null`/`is not null`、`len`/`lower`/`upper`/`ts`/`int`/`text`），严格类型语义 + SQLite 参数化下推与核心流式求值 59 用例零差异差分测试通过；内置 9 种取证时间纪元与时区切换（默认 `UTC+8`），检查器展示原始值与多纪元候选解码。
- **字节搜索 v1 与取证导出**：支持文本多编码（UTF-8 / ASCII / UTF-16LE / UTF-16BE / Latin-1）、Hex 通配符（`??`）、限长字节正则，分块重叠扫描且点击命中直达 Hex 对应偏移；支持 CSV（UTF-8 BOM + `.meta.json` 来源头）与 JSON Lines（首行 `_meta` 来源头）导出，时间字段同步导出原始值与解码值。
- **中文界面与可扩展主题接口**：默认清透浅青半透明圆润布局，支持文件拖入打开、左右栏拖拽调宽与折叠、快捷键（`Ctrl+O`/`Ctrl+F`/`Ctrl+Shift+F`/`Ctrl+E`/`Esc`）、全部文案抽离至 `ui/locales/zh-CN.json`，并预留 `ThemeDefinition` JSON 导入/导出接口。

---

## 仓库结构

- `core/crates/service/`：核心 `Service` trait 与 JSON/TS 友好 DTO 契约
- `core/crates/evidence/`：证据入口、工作副本、原件复核与 `sessions.jsonl` 会话日志
- `core/crates/format-sqlite/`：SQLite 安全只读适配器与 keyset 分页（预留 `sqlcipher` feature）
- `core/crates/format-plist/`：XML / binary plist 嗅探与树解析
- `core/crates/filter/`：DSL 词法/语法/校验/下推编译/流式求值与 9 纪元时间戳引擎
- `core/crates/byte-search/`：分块重叠字节搜索引擎
- `core/crates/export/`：CSV（UTF-8 BOM + `.meta.json`）与 JSONL 导出引擎
- `core/crates/core-app/`：组合实现 `Service` trait 的核心服务
- `core/crates/cli/`：`fdbv` 调试与脚本命令行工具
- `ui/`：React + TypeScript + Vite 前端（`ui/locales/zh-CN.json`、`ui/src/theme.css`）与 `ui/src-tauri/` Tauri 2 薄适配层
- `docs/`：[项目企划与计划书 v2.1](docs/plan-v2.1.md)、[M0 技术验证报告](docs/spikes.md)、[DSL 语法规范](docs/dsl-spec.md)

---

## 构建与运行

### 1. 运行测试与许可证检查

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check licenses
cargo deny --manifest-path ui/src-tauri/Cargo.toml --config deny.toml check licenses
```

### 2. 使用调试 CLI（`fdbv`）

```bash
# 查看文件信息与数据集
cargo run -p forensic-db-cli -- --json info <path>
cargo run -p forensic-db-cli -- --json datasets <path>

# 查询数据（支持双视图、过滤表达式与时区偏移）
cargo run -p forensic-db-cli -- --json rows <path> <table> --view main-with-wal --filter 'id >= 10' --limit 20

# 字节搜索（文本多编码 / Hex 通配符 / 字节正则）
cargo run -p forensic-db-cli -- --json search <path> --hex "53 51 ?? 69 74 65"

# 导出 CSV（含 UTF-8 BOM 与 .meta.json）或 JSONL
cargo run -p forensic-db-cli -- --json export <path> <table> --out out.csv --format csv
```

### 3. 构建并运行 Tauri 2 桌面端

```bash
cd ui
npm install
npm run build
cd ..
cargo build --release --manifest-path ui/src-tauri/Cargo.toml
```

编译产物位于 `ui/src-tauri/target/release/forensic-db-viewer.exe`（Linux 为 `ui/src-tauri/target/release/forensic-db-viewer`），可直接运行并拖入本地样本体验。

---

## 许可证与合规声明

- 主仓库采用 `MIT OR Apache-2.0` 双许可，主仓不引入任何 `GPL`/`LGPL`/`AGPL` 依赖（由 `deny.toml` 与 `cargo-deny` 强约束）。
- 本工具仅用于有合法授权的电子数据取证、安全研究与竞赛场景。
