# futileviewer MCP Server 接入指南

`futileviewer-cli mcp` 提供本地、严格只读的 stdio MCP（Model Context Protocol）服务端，采用换行分隔 JSON-RPC 2.0 协议（`protocolVersion: "2024-11-05"`），所有操作直接复用 `futileviewer-core` 的 `CoreService` 与严格参数校验。

---

## JSON-RPC 严格校验与强制 `initialize` 握手

服务端按 JSON-RPC 2.0 / MCP 规范严格校验每一条输入消息，不再静默丢弃批量或畸形请求：

- **`-32700` Parse error**：输入行不是合法 JSON。
- **`-32600` Invalid Request**：输入不是 JSON 对象（包括 JSON 数组批量请求 batch）、缺少 `jsonrpc` 或值不是字符串 `"2.0"`、缺少 `method` 或非字符串、`id` 类型非法（仅允许 string / number / null，或省略）、`params` 存在但不是对象或数组。畸形请求即使没有 `id` 也会返回 `-32600` 错误响应；合法通知（无 `id`）按规范不发送响应。
- **`-32002` Server not initialized**：服务端维护 `initialized` 状态；在收到有效 `initialize` 请求（并成功返回）之前，除 `initialize`、`ping` 与通知 `notifications/cancelled` 外的所有请求（含 `tools/list`、`tools/call`）统一返回 `-32002`。
- **`-32601` Method not found**：初始化完成后收到未知方法名。
- **`-32602` Invalid params**：`tools/call` 的 `params`/`arguments` 结构非法，或工具名未知（未知工具名现在直接返回 JSON-RPC `-32602` 错误，不再返回 `isError: true` 的工具结果）。

标准握手顺序：客户端发送 `initialize`（请求）→ 服务端返回 `protocolVersion`/`capabilities`/`serverInfo` → 客户端发送 `notifications/initialized`（通知，不产生响应）→ 之后调用 `tools/list` 与 `tools/call`。

---

## 启动方式与参数

```bash
futileviewer-cli mcp [全局参数] [--on-overlong-line disconnect|skip]
```

常用参数：

- `--work-dir <DIR>`：指定工作副本、BLOB 缓存与 `sessions.jsonl` 审计日志目录。
- `--zero-copy`：默认以 `immutable=1` 零拷贝只读打开（未指定时默认使用隔离工作副本）。
- `--fast-close`：退出或未显式指定 `fast` 时跳过退出阶段的完整 SHA-256 重算校验。
- `--on-overlong-line <disconnect|skip>`：单行 JSON-RPC 请求超过 `32 MiB` 上限（`MAX_MCP_LINE_BYTES`）时的处理策略：
  - `disconnect`（默认，fail-closed）：立即返回 `-32600` 错误响应并断开会话，不排空超长行剩余字节。
  - `skip`：返回 `-32600` 错误响应，流式排空该超长行剩余字节至换行符后继续处理后续合法请求；排空总量受 `64 MiB` 预算（`MAX_OVERLONG_DRAIN_BYTES`）限制，超出预算时返回断开错误并终止流，避免恶意无换行超长流永久占用连接。
- 全局 SQLCipher 参数（`--sqlcipher-key-file`、`--sqlcipher-preset`、`--sqlcipher-kdf-iter`、`--sqlcipher-page-size`、`--sqlcipher-hmac-algo`、`--sqlcipher-kdf-algo`、`--sqlcipher-plaintext-header-size`）及环境变量 `FUTILEVIEWER_SQLCIPHER_KEY` 会在服务端启动时生效；详见下文「SQLCipher 加密库支持与密钥安全」。
- 不推荐通过 `--sqlcipher-key` 在命令行 argv 中明文传递密钥：该值会暴露在 shell 历史与进程列表中。请优先使用 `--sqlcipher-key-file <PATH>` 或环境变量 `FUTILEVIEWER_SQLCIPHER_KEY`。

---

## 已暴露的 15 个只读工具

| 工具名 | 必填参数 | 说明 |
| --- | --- | --- |
| `open_source` | `path` | 以工作副本或 `zero_copy` 零拷贝只读打开证据文件（支持 `auto_link_companions`）；参数按 schema 白名单严格过滤，拒绝 `copy_dir`/`copyDir` 及任何未知字段。 |
| `close_source` | `source_id` | 关闭已打开数据源并清理隔离工作副本（可选 `fast`）。 |
| `list_sources` | — | 列出当前会话已打开的数据源。 |
| `list_datasets` | `source_id` | 列出数据源暴露的表/数据集。 |
| `get_schema` | `source_id`, `dataset` | 获取列结构与取证语义提示。 |
| `query_rows` | `source_id`, `dataset` | 按显示过滤 DSL 分页查询行数据（支持 `filter`/`sort`/`limit`/`page_size`/`cursor`/`tz_offset_secs`；`limit`/`page_size` 上限 `50000`，超出在入口明确报错；`tz_offset_secs` 取值范围为 `[-86400, 86400]` 秒，默认 `28800`）。 |
| `execute_sql` | `source_id`, `sql` | 执行严格只读的 SQLite `SELECT`/`PRAGMA` 查询（可选 `limit`，上限 `50000`，超出在入口明确报错）。 |
| `locate_offset` | `source_id`, `offset` | 将物理字节偏移映射回 SQLite 页、区域与表名。 |
| `locate_row` | `source_id`, `dataset`, `rowid` | 定位指定 `rowid` 的物理页与字节偏移。 |
| `hex_read` | `source_id` | 从 `main` 或 `wal` 读取有界原始字节 Hex 视图（可选 `offset`/`len`）。 |
| `byte_search` | `source_id`, `mode`, `pattern` | 在 `main` 或 `wal` 中执行 `text`/`hex`/`regex` 字节检索（可选 `limit`，上限 `50000`）。 |
| `search_log` | `source_id`, `query` | 流式检索文本/日志源（支持 `is_regex`/`ignore_case`/`strip_ansi`/`max_matches`）。 |
| `recover_deleted` | `source_id` | 扫描已提交历史 WAL 旧帧、freeblock、freelist 与未分配间隙，返回完整 `RecoveryReport`（含结构化 `records`、`fragments`、覆盖/截断统计与 `query` 过滤/`records` 摘要兼容字段）。 |
| `decode_blob` | `source_id` 或 `blob_id` | 对指定 `blob_id`/`target` 执行递归解码链，或使用 `descriptor_path` + `message`（`.binpb`）解码 Protobuf；描述符参数与 `session decode_blob` 共用严格校验。 |
| `verify_audit` | — | 校验工作目录下 `sessions.jsonl` 的 SHA-256 哈希链完整性。 |

---

## SQLCipher 加密库支持与密钥安全

- 当前 MCP 工具 schema **未提供独立的单次调用加密参数**（`open_source` 不接受 `key`/`sqlcipher_key` 等字段）；服务端进程会沿用启动时的全局 SQLCipher 参数与环境变量。
- 如需通过 MCP 打开加密 SQLite 库，请在启动 `futileviewer-cli mcp` 时配置 `--sqlcipher-key-file <PATH>`（或环境变量 `FUTILEVIEWER_SQLCIPHER_KEY`）以及所需的 `--sqlcipher-preset` 等全局参数；`open_source` 的 `open` 路径会显式走 SQLCipher 打开，而不是静默按明文打开。
- 若仅配置了 `--sqlcipher-preset` 等非密钥参数而未提供密钥，打开操作会返回明确错误（提示需要 `--sqlcipher-key`），不会降级为明文打开。
- **避免在 argv 中明文传递密钥**：`--sqlcipher-key <KEY>` 会出现在 shell 历史与进程列表中；请优先使用 `--sqlcipher-key-file` 或环境变量 `FUTILEVIEWER_SQLCIPHER_KEY`。若必须使用命令行参数，请在受控环境中执行并及时清理历史记录。

---

## 安全边界

1. **严格只读**：不提供任何写入原件、执行 shell 或任意文件写出的工具；SQLite 强制开启 `SQLITE_OPEN_READONLY`、`query_only=ON`、`trusted_schema=OFF`、`SQLITE_DBCONFIG_DEFENSIVE=1` 与只读 authorizer。
2. **输入边界与防内存放大**：
   - 所有参数沿用 `session` 严格类型校验，拒绝非预期类型静默回退（例如 `descriptor_path` 非字符串、仅传 `message` 未传 `descriptor_path`）。
   - 单行请求强制受 `MAX_MCP_LINE_BYTES = 32 MiB` 上限约束。`--on-overlong-line disconnect`（默认，立即断开）不排空剩余字节；`--on-overlong-line skip` 通过 `fill_buf`/`consume` 流式排空至换行符且总量受 `64 MiB` 预算限制，不会无界缓存或吞掉下一条请求字节；超出预算返回断开错误并终止。
   - `session` JSONL 模式复用同一 `32 MiB` 单行上限；超长行、非法 UTF-8 或 stdin I/O 读取错误会向 stdout 写入合法 JSON 错误行，并以非零退出码结束（不再静默成功退出）。
   - `tz_offset`/`tz_offset_secs` 统一限制在 `[-86400, 86400]` 秒范围内，越界返回明确参数错误。
   - `query_rows`、`execute_sql`、`byte_search` 的只读工具 schema 均标注 `limit`/`page_size` 的 `"maximum": 50000`，与 Service 层 SQL 行数硬上限一致；MCP 入口对超过 `50000` 的值直接返回明确错误，不会静默截断。
3. **退出清理**：stdio EOF 或断开后，服务端自动关闭当前会话内所有已打开数据源并清理临时工作副本；`close_source`/`close` 失败时保留数据源在待清理集合中以便退出阶段重试。
4. **CLI `export --force` 门禁（GLM-20 / GLM-21）**：
   - `futileviewer-cli export ... --out <PATH>` 若目标输出文件（CSV 还包括 `<PATH>.meta.json`）已存在且未传 `--force`，会返回 `PermissionDenied` 并提示使用 `--force`，不会覆盖已有文件。
   - 传入 `--force` 后允许覆盖普通输出文件；但原始检材、伴生文件（`-wal`/`-shm`/`-journal`）、隔离工作副本与审计日志 `sessions.jsonl` 即使在 `--force` 下也始终由 `core-app` 强制阻断，无法绕过。
   - 若导出目标父目录与打开的原始检材所在目录相同，CLI 会在 stderr 输出中文/英文告警提醒正在向检材目录写入新导出文件，但不阻止导出继续执行。
5. **Unix 平台非 UTF-8 文件名限制（GLM-33）**：当前 `Service::open(path: &str)` 接口以 UTF-8 字符串接收路径，Unix 平台上文件名含非 UTF-8 字节序列时无法通过当前 CLI/MCP 打开（Windows 使用 UTF-16 路径不受此限制）。

---

## 客户端接入配置示例

### Claude Desktop（`claude_desktop_config.json`）

```json
{
  "mcpServers": {
    "futileviewer": {
      "command": "/path/to/futileviewer-cli",
      "args": ["mcp", "--work-dir", "/path/to/futileviewer-work"]
    }
  }
}
```

### Cursor（`.cursor/mcp.json`）

```json
{
  "mcpServers": {
    "futileviewer": {
      "command": "futileviewer-cli",
      "args": ["mcp", "--on-overlong-line", "disconnect"]
    }
  }
}
```

### OpenCode（`opencode.json`）

```json
{
  "mcp": {
    "futileviewer": {
      "type": "local",
      "command": ["futileviewer-cli", "mcp"],
      "enabled": true
    }
  }
}
```
