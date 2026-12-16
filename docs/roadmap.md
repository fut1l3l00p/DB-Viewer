# ForensicDB Viewer 版本演进路线图（v0.2.1 – v0.5.0）

> 基准版本：`v0.2.0`（Electron + `napi-rs` + Rust Core v3 底座、主力内置格式与首批 6 个独立进程插件已落地）  
> 核心边界：保持「**本地、只读、单库/多库专项深度查看器 + 独立进程插件生态**」，主仓严格维持 `MIT OR Apache-2.0` 双许可，不做重型案件管理系统或磁盘镜像挂载。

---

## v0.2.1（已完成）：双向宿主插件服务 & 交互体验夯实

聚焦修复现有插件的 WAL 漏读隐患、打通宿主与插件的双向只读服务，并落盘第一批高性价比取证体验优化。

1. **双向 JSON-RPC 2.0 宿主服务（本次优先实施）**
   - 升级 `plugin-host`（`JsonRpcPluginClient`）支持双向请求调度：插件在执行任务期间可反向调用宿主提供的只读能力，支持调用计数上限与清晰错误码。
   - 在 `core-app` 中接入首批 3 项宿主服务，并在单次插件执行会话内复用已打开的只读 `SourceId`（避免对同一数据库重复创建 WAL 工作副本，结束时自动清理）：
     - `host.sqlite.query`：复用 Rust Core 加固只读 SQLite 引擎（**自动回放 `-wal`/`-shm` 受控工作副本**、可选 SQLCipher 参数、`query_only=ON` + authorizer 保护、`sessions.jsonl` 审计落盘）。
     - `host.blob.decode`：复用 `format-protobuf` 的递归 BLOB 解码链（支持 hex 输入与深度限制）。
     - `host.timestamp.decode`：复用 `timestamp` crate 的多纪元时间解析。
   - 抽离共享 Python 插件 Helper（`plugins/_sdk/fdbv_host.py`），改造 4 个 SQLite 类时间线插件（`wechat-ios`、`apple-ios`、`whatsapp-ios`、`instagram-ios`）与插件模板（`plugins/templates/python-plugin`），保留无宿主环境时的独立调试降级。
2. **逻辑记录到物理地址空间映射打通（已完成）**
   - `format-sqlite/src/page.rs` 新增纯 Rust Table B-Tree `locate_rowid` 精确行级定位（支持单页与多页 interior+leaf B-Tree），经 `core-app` / `napi-bridge` 暴露 `locate_row`。
   - 桌面端表格支持对 SQLite 表行（`rowid`）及带 `raw_offset` 列的 LevelDB/MMKV 行右键一键直达 Hex 偏移或页结构视图，形成「表格 ↔ 页结构 ↔ Hex」双向闭环。
3. **窄屏/侧栏自适应降级布局（已完成）**
   - 当窗口宽度 `<= 960px` 或手动折叠侧栏时，自动隐藏固定边栏并在主工具栏展示紧凑数据集下拉选择器，适配分屏与双视图对比场景。

---

## v0.3.0（已完成）：开箱即用闭环、CLI 对齐与工程化 CI

目标：让加密库、命令行自动化与跨平台构建达到“开箱即用”标准。

1. **加密数据库开箱支持（已完成）**
   - `format-sqlite` 内置 4 套常见 SQLCipher 参数 preset（`sqlcipher4`、`sqlcipher3`、`wechat_android`、`wechat_pc_raw`），Release 流水线支持 `--features sqlcipher` 构建。
   - `format-mmkv` 实现纯 Rust **AES-128-CFB-128** 解密（自动读取 `.crc` 16 字节 IV 或显式指定 IV），并保留历史覆盖记录。
2. **`fdbv` CLI 与 `napi-bridge` 全能力对齐（已完成）**
   - 在 `core/crates/cli` 中补齐 `sql`、`locate-offset`、`locate-row`、`recover-deleted`、`decode-blob`、`mmkv-decrypt`、`sqlcipher-presets`、`profiles`、`plugin-list`、`plugin-call`、`verify-audit` 子命令。
   - 新增 `fdbv session` **JSONL 交互/批处理会话模式**，支持脚本与 AI Agent 复用单个只读服务实例连续执行命令。
3. **证据覆盖率透明度与轻量哈希链审计（已完成）**
   - 删除恢复等输出附带预算/截断覆盖率元数据。
   - 为 `sessions.jsonl` 增加 `prev_sha256` / `entry_sha256` 哈希链写入与 `verify_session_chain()` / `fdbv verify-audit` 篡改校验（兼容旧无哈希行）。
4. **GitHub Actions CI/CD 流水线（已完成）**
   - 新增 `.github/workflows/ci.yml`（双平台 Rust 测试、`clippy`、`napi-bridge`、`cargo-deny`、前端 `tsc` + `vite build`）与 `.github/workflows/release.yml`（tag 自动构建 Windows/Linux 制品并生成 `SHA256SUMS.txt` 发布 Release）。

---

## v0.4.0：深度反序列化与通用时间线视图（纯 Rust / TS 稳步落地）

目标：聚焦无外部编译/样本瓶颈的高收益核心能力。

1. **桌面端通用时间线可视化容器**
   - 统一承接所有 `app_timeline` 插件输出的标准事件流。
   - 提供时间分布热力图、按日/按来源库/按类别下钻筛选，以及点击事件直接回跳原表记录与 Hex 字节偏移。
2. **结构化反序列化能力升级**
   - `format-protobuf` 支持导入 `.proto` / `FileDescriptorSet` 描述符（纯 Rust `prost-reflect`），还原真实字段名与枚举值。
   - 扩展 BLOB 递归解码链：新增 `zstd`、`lz4`、`msgpack`、`cbor`、`NSKeyedArchiver` 展开（覆盖 Apple `NoteStore.sqlite`、Chromium/Electron 缓存等常见载荷）。

---

## v0.5.0：本地只读 MCP Server 与插件运行时体验

目标：打通 AI Agent 生态接口与插件开箱体验。

1. **本地只读 MCP Server 封装**
   - 基于稳定的 `core-app` / `fdbv session` 契约提供轻量只读 MCP Server，支持 AI Agent 在取证与 CTF 场景下直接调用格式探测、只读 SQL、偏移反查、BLOB 解码与删除记录提取。
2. **插件分发与运行时体验优化**
   - 增加插件清单签名/完整性校验、本机 Python/外部运行时环境检测与依赖引导。

---

## v0.5.2（样本驱动迭代）：真实样本插件与回归基准集

> 说明：以下项依赖真实取证样本进行逆向与准确率验证，按样本获取节奏独立推进，不阻塞 `v0.4.0` / `v0.5.0`。

1. **国产/主流通信 App 深度插件**：Android 微信（通过 `host.sqlite.query` + SQLCipher 参数）、QQ / NTQQ（去头 + 密钥推导 + 语义时间线）、WhatsApp `.crypt14/15` 解密辅助插件。
2. **真实样本回归基准集**：建立覆盖损坏 B-Tree、大体积 WAL、overflow page、碎片化 freeblock、VACUUM 残留及千万级行的自动化回归基准，量化删除恢复召回率与查询延迟。

---

## v0.5.5（v0.5 之后再评估）：重型底层与分仓 C 扩展

> 说明：以下两项涉及外部 C 库 Windows 交叉编译/独立分仓分发或 C FFI 底层 VFS 调试，留待 `v0.5.0` 完成后按实际使用频率决定是否投入。

1. **独立分仓 C 扩展格式插件（许可证隔离）**
   - **Windows ESE / Jet Blue 插件（`libesedb`，LGPL 隔离）**：支持 `WebCacheV01.dat`、`Windows.edb`、`SRUDB.dat`。
   - **Berkeley DB 插件（AGPL 隔离）**：支持 Linux/老旧应用 `.db` 文件。
2. **自定义只读 SQLite VFS（超大库零复制 WAL 回放）**
   - 面向数 GB 级 SQLite 数据库，探索通过 C FFI 实现只读 `sqlite3_vfs` + 只读内存 WAL-index 模拟，在不复制临时工作副本、不写入原件目录的前提下完成主库 + WAL 联合查询。
