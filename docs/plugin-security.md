# futileviewer 插件安全与完整性校验规范

futileviewer 通过独立 OS 进程（stdio JSON-RPC 2.0，`Content-Length` 分帧）隔离所有第三方格式插件、密钥推导辅助工具与时间线插件。本文说明 `manifest.json` 完整性校验配置、发现阶段零执行保证与 Windows 路径边界。

---

## `manifest.json` 字段说明

```json
{
  "id": "example-plugin",
  "name": "示例插件",
  "version": "1.0.0",
  "kind": "app_timeline",
  "license": "MIT",
  "command": "python3",
  "args": ["plugin.py"],
  "formats": ["sqlite"],
  "description_zh": "示例时间线插件",
  "entry": "plugin.py",
  "sha256": "<64位小写hex>",
  "files_sha256": {
    "helper.py": "<64位小写hex>"
  }
}
```

- `entry`（可选）：相对于插件根目录的待校验入口脚本/可执行文件路径；省略时默认绑定实际执行的脚本或编译型二进制。
- `sha256`（可选）：`entry` 文件的 SHA-256 摘要（64 位十六进制，不区分大小写）。
- `files_sha256`（可选）：辅助脚本、SDK 模块或捆绑解释器（如 `bin/python.exe`）的相对路径 → SHA-256 映射。

---

## 校验范围（`PluginIntegrityStatus`）

| 状态 | 含义 | 是否允许启动 |
| --- | --- | --- |
| `verified` (`scope: "entry_and_helpers"`) | `entry` 与 `files_sha256` 全部匹配 | 允许（使用已校验 canonical 路径执行，避免 TOCTOU） |
| `verified` (`scope: "entry_only"`) | 仅固定入口脚本，未固定其他导入模块 | 允许（UI 显式提示范围） |
| `verified` (`scope: "helpers_only"`) | 仅固定 `files_sha256`，未固定入口 | 允许（仍强制校验命令路径与捆绑解释器固定） |
| `unconfigured` | 未配置 `sha256` 与 `files_sha256` | 允许（仍拦截阴影/逃逸/别名） |
| `mismatch` | 哈希不匹配、路径逃逸、阴影解释器或内联执行参数 | **禁止启动** |
| `missing_entry` | 找不到入口文件、依赖文件或命令 | **禁止启动** |

---

## 运行时解析状态（`PluginRuntimeStatus`）

自 `v0.4.0` 起，`PluginRuntimeInfo.status` 使用结构化枚举（不再依赖错误文本前缀判断）：

- `available`：命令路径已通过规范化与安全检查并成功解析（注意：发现阶段不执行任何子进程，`version` 恒为 `null`）。
- `skipped_integrity_failed`：因插件完整性校验返回 `mismatch` 或 `missing_entry`，已跳过运行时解析。
- `path_invalid`：命令为空、包含非法别名/逃逸/阴影或 Windows NTFS ADS 语法。
- `unavailable`：未在 `PATH` 或插件目录中找到对应可执行文件。

---

## 安全防护与 Windows 边界

1. **发现阶段零子进程**：`inspect_plugins` 与 `probe_plugin_runtime` 仅做纯路径解析与哈希计算，绝不自动执行 `--version`，杜绝发现阶段代码执行、管道挂起与孤儿进程泄漏。
2. **目录内解释器阴影防护**：
   - 裸解释器名（如 `python`/`node`/`ruby`/`perl`/`sh`/`bash`/`cmd`/`pwsh`/`powershell`/`php`/`lua`/`tclsh`）严格从系统 `PATH` 解析，并跳过空项与 `.`。
   - 插件根目录若出现同名文件（含 `.exe`/`.cmd`/`.bat`/`.com` 及无扩展名变体）立即拒绝。
   - 相对路径解释器（如 `bin/python.exe`）必须显式固定在 `files_sha256` 中。
3. **禁止内联执行参数（已配置哈希固定时）**：当清单配置了 `sha256`（或 `entry` 固定）时，解释型插件会拦截 `-c`/`-m`/`-e`/`--eval`/`/c`/`/k`/`-Command`/`-EncodedCommand`/`-enc`/`-r` 等内联代码执行参数，确保实际执行目标与 `manifest.entry` 一一对应。未配置 `sha256` 的插件（`unconfigured`）允许调试脚本参数，但 `spawn` 仍强制走统一路径规范化校验并拦截目录内解释器阴影、尾随空格/点别名与 Windows NTFS ADS 语法。
4. **路径规范化与 Windows 特殊语法**：
   - 拒绝前导/尾随空格及路径段尾随点/空格别名（例如 `bin\node.exe.`、`node.exe `）。
   - **NTFS ADS（Alternate Data Streams）拦截**：在 Windows 下拒绝除盘符前缀（如 `C:\`、`\\?\C:\`）以外任何包含 `:` 的路径段（如 `bin/python.exe:stream`、`tool.exe:$DATA`）。
   - **Windows 8.3 短名边界说明**：`resolve_command_path` 调用 `fs::canonicalize` 会将已存在的 8.3 短名解析为 NTFS 长路径，但由于短名生成取决于具体卷与系统配置，**插件清单的 `command`、`entry`、`files_sha256` 必须统一填写规范长路径**，不得依赖短名别名。
5. **共享 SDK 路径**：仓内插件统一从 `plugins/_sdk/futileviewer_host.py` 导入双向 JSON-RPC 宿主客户端。
