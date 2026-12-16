# M0 技术验证报告（Spikes Report）

> 文档状态：M0 完成（5 项技术验证全部通过，无阻塞项）
> 日期：2026-12-15
> 关联文档：[`docs/plan-v2.1.md`](plan-v2.1.md)、[`docs/dsl-spec.md`](dsl-spec.md)、[`deny.toml`](../deny.toml)

---

## 0. 实测环境与结论总览

### 0.1 测试环境

| 维度 | Windows 主机 | WSL（Ubuntu） |
|---|---|---|
| Rust 工具链 | `rustc 1.99.1` / `cargo 1.99.1`（`x86_64-pc-windows-msvc`） | `rustc 1.99.1` / `cargo 1.99.1`（`x86_64-unknown-linux-gnu`） |
| C/构建工具 | MSVC（`cc-rs` 自动定位） | `gcc 15.2.0`、`perl`、`cmake`、`pkg-config 2.5.1` |
| 运行时 | `Node v24.21.0`、`Python 3.14.8` | `OpenSSL 3.5.5`（系统无 `libssl-dev`） |
| `cargo-deny` | 本机未安装（已落盘 `deny.toml` 基线，并用 `cargo metadata` 完成替代扫描） | 未安装 |

### 0.2 五项验证总览

| 编号 | 验证主题 | 结果 | 核心实测结论 |
|---|---|---|---|
| Spike ① | SQLite `ro` / WAL / `immutable=1` / `-shm` 与 §4.3 安全加固 | **通过** | `SQLITE_OPEN_READ_ONLY` 打开 WAL 库仍会**修改或自动新建** `-shm`/`-wal`；仅 `?immutable=1` 做到零写入但忽略 `-wal`；§4.3 6 项加固全部通过，中断取消延迟 `0.0295 ms` |
| Spike ② | `rusqlite` + SQLCipher 双平台构建 | **通过** | WSL 31.67 s 零配置通过；Windows 需 Perl + `CONFIGURE_INSIST=1` 且冷编译耗时 14m54s（无须 NASM）；双平台均验证 `SQLCipher 4.5.7 community` 与自定义参数加解密 |
| Spike ③ | Tauri 2 二进制 IPC 吞吐与依赖许可证审计 | **通过** | 64 MB 负载下 `json_base64` 膨胀 33.3%、耗时 `224.8 ms`（`285 MB/s`）；`Response` 为近零开销移动、`Channel` 1 MB 分块达 `2,903 MB/s`；328 个依赖包中 0 个纯 GPL/LGPL/AGPL，检出 5 个未修改 `MPL-2.0` 传递依赖 |
| Spike ④ | 1M 行表 `OFFSET` vs `keyset` 分页耗时 | **通过** | `OFFSET 999,900` 耗时 `203.9 ms`（超出 100 ms 目标）；主键 `keyset` 稳定 `0.08 ms`，复合索引 `keyset` 稳定 `0.09–0.24 ms`，`COUNT(*)` 冷启动 `43.4 ms` |
| Spike ⑤ | `ts-rs` vs `specta` TS 类型生成选型 | **通过** | **选定 `ts-rs 10.1.0`**（稳定版、直接读取 `#[serde(...)]`、开箱即用）；`specta 2.0.0-rc.29` 仍处 RC 阶段且存在破坏性变更与默认拒绝 `i64`/`u64` |

---

## 1. Spike ①：SQLite 只读 / WAL / `immutable=1` / `-shm` 与安全加固

### 1.1 复现命令

```bash
python scripts/gen_m0_fixtures.py
cargo run --release -p m0-spikes -- --fixtures _work/m0_fixtures --out _work/spike1_4_results.json
```

合成样本 `wal_test.db`（8,192 字节，含 10 行已 checkpoint 数据）配套未 checkpoint 的 `wal_test.db-wal`（4,152 字节，含 5 行增量数据）与 `wal_test.db-shm`（32,768 字节）。每组用例均在独立 `tempfile::TempDir` 中运行，打开查询 `SELECT COUNT(*) FROM events` 并关闭后比对所有文件的 SHA-256、mtime 与新增文件。

### 1.2 文件完整性实测结果

| 用例 | 副本文件组 | 打开标志 | 返回行数 | 新建文件 | 内容/mtime 发生变更 |
|---|---|---|---:|---|---|
| `ro_full_group` | `db` + `-wal` + `-shm` | `SQLITE_OPEN_READ_ONLY` | 15 | 无 | **`wal_test.db-shm`**（SHA-256 与 mtime 均变） |
| `ro_db_and_wal_no_shm` | `db` + `-wal` | `SQLITE_OPEN_READ_ONLY` | 15 | **`wal_test.db-shm`** | **`wal_test.db-shm`**（自动创建并写入 32,768 B） |
| `ro_main_only` | 仅 `db`（WAL 模式） | `SQLITE_OPEN_READ_ONLY` | 10 | **`-shm`、`-wal`** | 自动创建 `32,768 B` `-shm` 与 `0 B` `-wal` |
| `uri_immutable_with_wal` | `db` + `-wal` + `-shm` | `file:...?immutable=1` + `READ_ONLY \| URI` | **10** | **无** | **无**（3 个文件 SHA-256 与 mtime 零变更） |

### 1.3 §4.3 安全加固实测结果（`rusqlite 0.32.1` + `libsqlite3-sys 0.30.1`）

| 加固项 | API / 语句 | 实测结果 |
|---|---|---|
| 只读写入拦截 | `PRAGMA query_only = ON` | 查询返回值 `1`；执行 `CREATE TABLE t(x INT)` 返回 `attempt to write a readonly database` |
| 禁用受信任 Schema | `PRAGMA trusted_schema = OFF` | 查询返回值 `0` |
| 防御模式 | `conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)` | 设置返回 `true`，回读配置值为 `true` |
| 禁用扩展加载 | 默认禁用 + 只读 authorizer | 执行 `SELECT load_extension('nonexistent')` 返回 `not authorized` |
| 只读 Authorizer | `conn.authorizer(Some(...))` | `SELECT COUNT(*) FROM events` 返回 `15`；`ATTACH DATABASE ':memory:' AS aux` 返回 `not authorized` |
| 进度回调取消 | `conn.progress_handler(1000, ...)` | 中止 10M 步递归 CTE，返回 `interrupted`，总耗时 `0.1348 ms` |
| 跨线程中断取消 | `conn.get_interrupt_handle().interrupt()` | 50 ms 后后台线程触发中断，**中断调用到报错延迟 `0.0295 ms`**（目标 `< 200 ms`） |

### 1.4 结论与工程落地

1. **仅靠 `SQLITE_OPEN_READ_ONLY` 无法保证检材目录零写入**：只要主库头标记为 WAL 模式，即便只读打开也会修改或新建 `-shm`/`-wal`。
2. **确认采用 v2.1 证据入口模型**：默认必须将主库及配套 `-wal`/`-shm`/`-journal` 同组复制到隔离的工作副本目录后再打开；当用户主动选择「零复制模式」时，以 `?immutable=1` 打开原件，并在 UI 状态栏显式标注「仅主库视图，未包含 WAL」。
3. §4.3 全部安全加固项均已在 `rusqlite 0.32` 实测可用，直接复用至 M1 `format-sqlite` crate。

---

## 2. Spike ②：`rusqlite` + SQLCipher 双平台构建

### 2.1 复现命令与隔离方案

独立工程 `spikes/spike2-sqlcipher/`（通过根 `Cargo.toml` 的 `exclude` 与主 workspace 隔离，避免 Cargo feature 合并污染 `m0-spikes`），依赖 `rusqlite 0.32.1`（`features = ["bundled-sqlcipher-vendored-openssl"]`，内部链接 `libsqlite3-sys 0.30.1` + `SQLCipher 4.5.7 community` + `openssl-src 300.6.1+3.6.3` / `OpenSSL 3.6.3`，`no-asm` 模式）。

- WSL：`CARGO_TARGET_DIR=/tmp/fdbv-spike2-wsl cargo run`
- Windows：进程级前置 MSYS2 `perl` 路径并设置 `CONFIGURE_INSIST=1` 后执行 `cargo run --manifest-path spikes/spike2-sqlcipher/Cargo.toml`

### 2.2 双平台实测对比

| 平台 | Target | 构建+运行耗时 | 退出码 | `PRAGMA cipher_version` | 3 项加解密校验 |
|---|---|---:|---:|---|---|
| WSL Ubuntu | `x86_64-unknown-linux-gnu` | **31.67 s** | 0 | `4.5.7 community` | 3/3 通过 |
| Windows MSVC | `x86_64-pc-windows-msvc` | **895.81 s**（14m54s） | 0 | `4.5.7 community` | 3/3 通过 |

3 项功能校验详情（双平台完全一致）：
1. `cipher_version`：返回 `4.5.7 community`，密文库前 16 字节非明文 `SQLite format 3\0`。
2. `wrong_key_rejected`：只读打开并传入错误口令时查询 `sqlite_master` 返回 `file is not a database`；传入正确口令只读打开返回全部 2 行。
3. `custom_params_raw_hex_key`：使用 32 字节原始 hex key + `cipher_compatibility = 3` + `kdf_iter = 64000` + `cipher_page_size = 1024`（模拟 WCDB/SQLCipher 3 变体），只读重开精确还原写入记录。

### 2.3 发现的工程坑点与应对

1. **Windows 源码编译 OpenSSL 前置条件与耗时**：
   - 无 `perl` 时直接失败（`Command 'perl' not found`）；
   - 使用 MSYS2 Cygwin Perl（`x86_64-cygwin-thread-multi`）时 OpenSSL `Configure` 会报错 `This perl implementation doesn't produce Windows like paths`，需通过进程级环境变量 `CONFIGURE_INSIST=1` 放行；由于 `openssl-src` 默认启用 `no-asm`，无需 NASM，且生成的 `.exe` 在普通 PATH 下可独立运行。
   - 冷编译耗时近 15 分钟。**应对方案**：在 `format-sqlite` 中将 SQLCipher 放在独立 Cargo feature（如 `sqlcipher`）下，v0.1 日常开发默认用 `bundled`（秒级编译），v0.2 / CI 发布构建启用 `sqlcipher` 并配合 Strawberry Perl 或预编译 OpenSSL（`vcpkg` + `OPENSSL_DIR`）及 `sccache` 缓存。
2. **原始 Hex Key PRAGMA 语法**：必须加引号写成 `PRAGMA key = "x'...'";`，不加引号的 `PRAGMA key = x'...'` 会触发 SQLite 语法错误（offset 13）。

---

## 3. Spike ③：Tauri 2 二进制 IPC 吞吐与许可证审计

### 3.1 复现命令

```bash
cargo run --release --manifest-path spikes/spike3-tauri-ipc/Cargo.toml
```

测试版本：`tauri 2.13.1`、`base64 0.22.1`、`serde 1.0.230`、`serde_json 1.0.157`；每种大小 1 次预热 + 5 次迭代取均值（`--release`）。

### 3.2 吞吐实测结果

| 负载 | 路径 | 平均耗时（ms） | 传输字节数 | 吞吐（MB/s） |
|---|---|---:|---:|---:|
| 1 MB | `json_base64`（编解码全流程） | 6.16 | 1,398,115（×1.333） | 162.5 |
| 1 MB | `tauri::ipc::Response`（Raw） | ~0.00008 | 1,048,576（×1.000） | 近零开销所有权移动 |
| 1 MB | `tauri::ipc::Channel`（Raw，1 MB/块） | 0.46 | 1,048,576（×1.000） | 2,158.6 |
| 16 MB | `json_base64`（编解码全流程） | 87.29 | 22,369,635（×1.333） | 183.3 |
| 16 MB | `tauri::ipc::Response`（Raw） | ~0.00006 | 16,777,216（×1.000） | 近零开销所有权移动 |
| 16 MB | `tauri::ipc::Channel`（Raw，1 MB/块） | 7.05 | 16,777,216（×1.000） | 2,268.9 |
| 64 MB | `json_base64`（编解码全流程） | 224.79 | 89,478,499（×1.333） | 284.7 |
| 64 MB | `tauri::ipc::Response`（Raw） | ~0.00006 | 67,108,864（×1.000） | 近零开销所有权移动 |
| 64 MB | `tauri::ipc::Channel`（Raw，1 MB/块） | 22.05 | 67,108,864（×1.000） | 2,903.0 |

> 边界说明：本次基准实测的是 Rust 侧 `Response` / `Channel` 类型构造与回调吞吐，不含 WebView2/WebKitGTK 跨进程桥接开销；端到端 UI 实测将在 M1 最小 Tauri 窗口搭建完成后补齐。

### 3.3 Tauri 2 依赖许可证审计

通过 `cargo metadata --manifest-path spikes/spike3-tauri-ipc/Cargo.toml --format-version 1` 扫描全部 **328 个包**：
- **纯 GPL / LGPL / AGPL 依赖**：**0 个**。
- **可选多许可**：仅 `r-efi`（5.3.0、7.2.0）为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later`，主仓按 `MIT` 或 `Apache-2.0` 采用，无 copyleft 传导。
- **弱文件级 Copyleft（`MPL-2.0`）**：检出 5 个 Tauri 传递依赖（`cssparser 0.38.0`、`cssparser-macros 0.7.1`、`dtoa-short 0.3.5`、`option-ext 0.2.0`、`selectors 0.41.0`）。因主仓不修改这些 crate 源码，符合 `MIT OR Apache-2.0` 聚合分发要求，已在 [`deny.toml`](../deny.toml) 中单列注释放行未修改 `MPL-2.0`，发布时统一计入 `THIRD_PARTY.md`，同时继续严格禁止任何 `GPL`/`LGPL`/`AGPL`。

---

## 4. Spike ④：1M 行表分页性能实测

### 4.1 复现命令与样本

样本 `_work/m0_fixtures/perf_1m.db`（130.8 MB，含 `messages` 1,000,000 行 + 复合索引 `idx_messages_ts(ts_ms, id)`，以及 `kv_store` 1,000 行 `WITHOUT ROWID` 表），开启 §4.3 全部只读安全加固，每页 `LIMIT 100`，1 次预热 + 3 次取均值（`--release`）。

### 4.2 实测耗时对比

| 查询场景 | 深度 / 锚点 | 返回行数 | 冷启动（ms） | 热运行均值（ms） | 区间（min–max ms） |
|---|---|---:|---:|---:|---|
| `COUNT(*)` | 全表 1,000,000 行 | 1 | 43.40 | 29.99 | 18.83–49.18 |
| `OFFSET` 分页 | `0` | 100 | — | 0.11 | 0.10–0.12 |
| `OFFSET` 分页 | `10,000` | 100 | — | 0.25 | 0.24–0.28 |
| `OFFSET` 分页 | `100,000` | 100 | — | 18.76 | 16.82–21.11 |
| `OFFSET` 分页 | `500,000` | 100 | — | **122.04** | 100.27–146.11 |
| `OFFSET` 分页 | `999,900` | 100 | — | **203.89** | 195.15–216.20 |
| `keyset`（主键 `id > ?`） | `0` | 100 | — | **0.09** | 0.08–0.09 |
| `keyset`（主键 `id > ?`） | `100,000` | 100 | — | **0.08** | 0.08–0.09 |
| `keyset`（主键 `id > ?`） | `500,000` | 100 | — | **0.08** | 0.07–0.08 |
| `keyset`（主键 `id > ?`） | `999,900` | 100 | — | **0.08** | 0.07–0.09 |
| `keyset`（复合索引 `(ts_ms, id)`） | `0` | 100 | — | **0.09** | 0.09–0.10 |
| `keyset`（复合索引 `(ts_ms, id)`） | `500,000` | 100 | — | **0.12** | 0.10–0.14 |
| `keyset`（复合索引 `(ts_ms, id)`） | `999,900` | 99 | — | **0.24** | 0.22–0.25 |
| `WITHOUT ROWID`（`k > ?`） | 起点 / 中点 | 100 | — | **0.16–0.17** | 0.15–0.20 |

### 4.3 结论

1. `OFFSET` 在 50 万行之后线性退化至 `122–204 ms`，超出 plan v2.1 §7.1 的 `< 100 ms` 翻页目标。
2. 主键与复合索引 `keyset` 分页在 100 万行任意深度均稳定在 **`0.08–0.24 ms`**（远低于 100 ms 目标，较 `OFFSET` 快约 1,000 倍）；`WITHOUT ROWID` 表同样稳定在 `0.16–0.17 ms`。
3. 100 万行冷启动 `COUNT(*)` 仅 `43.4 ms`，异步行数统计策略可稳定保障首屏无阻塞。

---

## 5. Spike ⑤：`ts-rs` vs `specta` 选型实测

### 5.1 复现命令

```bash
cargo run --manifest-path spikes/spike5-ts-gen/Cargo.toml
```

### 5.2 实测对比

| 维度 | `ts-rs 10.1.0` | `specta 2.0.0-rc.29` + `specta-serde 0.0.16` + `specta-typescript 0.0.16` |
|---|---|---|
| 版本稳定性 | 稳定正式版（10.x） | 仍处 RC / 0.0.x 阶段，近期移除了 `serde_json` feature 与容器级 `#[specta(tag)]` |
| 默认导出行为 | 一次通过，生成 5 个独立 `.ts` 文件 | **默认配置报错失败**（`BigIntForbidden`），必须手动开启 `enable_lossless_bigints` |
| `i64` / `u64` 映射 | `bigint` | 开启配置后为 `bigint`（`usize` 亦映射为 `bigint`） |
| `f64` 映射 | `number` | `number \| null`（引入多余可空语义） |
| `Option<T>` 字段 | `next_cursor: string \| null` | `next_cursor?: string \| null` |
| 泛型与标签枚举 | 原生生成 `PageResult<T>` 与精确 `kind`/`value` 联合类型 | 需额外引入 `specta-serde` 适配器 |

### 5.3 选型结论

- **正式选定 `ts-rs 10.1.0`** 作为 `core-service` DTO 到 TypeScript 的类型生成方案（已接入 `core/crates/service/` 并通过单元测试验证导出）。
- **JSON 与 64 位整数约定**：`serde_json` 输出标准 JSON 数字，JavaScript `JSON.parse` 仅对 $\pm(2^{53}-1)$ 内整数无损；对于 `SourceId` 等透明包装类型，显式标注 `#[ts(type = "string")]`；对于可能超过 $2^{53}-1$ 的 SQLite 64 位整数（如 Windows FILETIME、雪花 ID），M1/M2 在检查器与导出层保留原始 64 位精度处理。

---

## 6. M0 交付清单与退出标准核验

| 交付项 | 路径 | 验收状态 |
|---|---|---|
| Rust Workspace 与许可证基线 | [`Cargo.toml`](../Cargo.toml)、[`deny.toml`](../deny.toml) | 已落地（`cargo metadata` 核验无纯 GPL/LGPL/AGPL） |
| Service trait 与 DTO 初版 | [`core/crates/service/`](../core/crates/service/src/lib.rs) | `cargo test --workspace` 7/7 通过、`clippy -D warnings` 与 `fmt --check` 通过 |
| DSL 语法规范与测试样例 | [`docs/dsl-spec.md`](dsl-spec.md)、[`tests/dsl_cases.json`](../tests/dsl_cases.json) | 59 个用例 JSON 校验通过（含解析、报错、严格类型、差分测试） |
| 合成 Fixture 生成脚本 | [`scripts/gen_m0_fixtures.py`](../scripts/gen_m0_fixtures.py) | 实测生成 `wal_test.db`（含未 checkpoint WAL）与 1M 行 `perf_1m.db` |
| 5 项技术验证代码与结论 | [`spikes/`](../spikes/)、[`docs/spikes.md`](spikes.md) | 5/5 实测通过，无阻塞项 |

---

## 7. 基于 M0 实测的工期估算（v0.1 – v0.3）

基于本机与 OpenCode 协同开发实测效率（M0 全部 5 项验证 + 契约落盘在 1 个工作单元内完成，且核心瓶颈均已量化消除），后续各里程碑预估如下（按单人 + AI 协同的有效开发日计）：

| 里程碑 | 目标范围 | 预估工期 | 关键风险与缓冲 |
|---|---|---:|---|
| **M1 打开与浏览（带 UI）** | 证据入口/工作副本/复核、会话日志、`format-sqlite`（双视图）、`format-plist`、Tauri 2 最小中文 UI（表格/树/Hex）+ 极简调试 CLI | 4–6 天 | 首次 Tauri 2 + React 虚拟滚动与端到端 `ipc::Response` 联调 |
| **M2 过滤与时间** | `filter`（DSL 解析/下推/流式差分零差异）、时间戳多纪元解码 + UTC+8 时区、取消与进度 | 3–4 天 | 严格类型差分测试集与 SQLite UDF 注册 |
| **M3 搜索与导出 → v0.1** | `byte-search`（多编码/通配符/分块 `pread`）、CSV/JSONL 导出（含来源头）、快捷键与基准 | 3–4 天 | 跨块重叠边界与大文件搜索取消响应 |
| **M4 SQLCipher 与语义** | `sqlcipher` feature（独立构建/CI 缓存）、Profile 引擎 + Safari/WhatsApp 首批 Profile、文件夹 ATTACH、只读 SQL 控制台 | 4–5 天 | Windows SQLCipher 编译缓存配置与真实/脱敏样本 Schema 对齐 |
| **M5 取证增强 → v0.2** | `pagemap`（偏移反查/空闲区着色）、WAL 帧列表、BLOB 解码链、多编码、Agent CLI 初版（`--json`） | 5–6 天 | SQLite B-tree/溢出页/freelist 解析与 fuzz 覆盖 |
| **M6 插件与翻译 → v0.3** | JSON-RPC stdio 插件宿主 + 模板、密钥推导辅助插件（独立仓）、LevelDB 插件、离线翻译、完整 Agent CLI | 5–7 天 | 跨平台子进程隔离、超时回收与原件零接触测试 |
