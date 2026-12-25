//! Lightweight, strictly read-only stdio MCP (Model Context Protocol) server.
//!
//! Speaks newline-delimited JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`)
//! over stdin/stdout, delegating all forensic operations directly to
//! `CoreService` with the same strict argument validation as `futileviewer-cli session`.

use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;

use futileviewer_core::CoreService;
use futileviewer_service::{Service, SourceId};
use serde_json::{json, Value};

use crate::{process_session_line, session_bool_strict, OpenCliOptions, SessionLineOutcome};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// Hard cap on a single newline-delimited JSON-RPC request line (32 MiB, N-52).
pub const MAX_MCP_LINE_BYTES: usize = 32 * 1024 * 1024;
/// Total drain budget for `Skip` policy when discarding an overlong line (64 MiB, GLM-25).
pub(crate) const MAX_OVERLONG_DRAIN_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    drain_on_overlong: bool,
) -> io::Result<Option<Result<String, String>>> {
    read_line_bounded_with_limits(
        reader,
        max_bytes,
        drain_on_overlong,
        MAX_OVERLONG_DRAIN_BYTES,
        "MCP request",
    )
}

pub(crate) fn read_line_bounded_with_limits<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    drain_on_overlong: bool,
    max_drain_bytes: usize,
    line_kind: &str,
) -> io::Result<Option<Result<String, String>>> {
    let mut buf = Vec::new();
    let n = (&mut *reader)
        .take((max_bytes as u64).saturating_add(1))
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes && !(buf.len() == max_bytes + 1 && buf.last() == Some(&b'\n')) {
        // K-07: Only drain remainder of an oversized line when continuing (`Skip`);
        // in fail-closed `Disconnect` mode return immediately so an unterminated
        // oversized input cannot hang the server indefinitely.
        if drain_on_overlong && buf.last() != Some(&b'\n') {
            // GLM-25: Bound total bytes drained so a malicious stream without a
            // newline cannot keep a `Skip` connection busy forever.
            let mut drained = 0usize;
            loop {
                let chunk = reader.fill_buf()?;
                if chunk.is_empty() {
                    break;
                }
                if let Some(nl_idx) = chunk.iter().position(|&b| b == b'\n') {
                    let consume = nl_idx + 1;
                    if drained.saturating_add(consume) > max_drain_bytes {
                        return Err(overlong_drain_budget_error(line_kind, max_drain_bytes));
                    }
                    reader.consume(consume);
                    break;
                }
                let consumed = chunk.len();
                if drained.saturating_add(consumed) > max_drain_bytes {
                    return Err(overlong_drain_budget_error(line_kind, max_drain_bytes));
                }
                drained += consumed;
                reader.consume(consumed);
            }
        }
        return Ok(Some(Err(format!(
            "{line_kind} line exceeds maximum allowed size ({max_bytes} bytes)"
        ))));
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(Some(Ok(s))),
        Err(e) => Ok(Some(Err(format!("invalid UTF-8 in {line_kind} line: {e}")))),
    }
}

fn overlong_drain_budget_error(line_kind: &str, max_drain_bytes: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{line_kind} overlong line drain exceeded {max_drain_bytes} byte budget; disconnecting"
        ),
    )
}

fn write_json_rpc_error<W: Write>(writer: &mut W, message: String) {
    let err_resp = json_rpc_error(Value::Null, -32600, message);
    if let Ok(text) = serde_json::to_string(&err_resp) {
        let _ = writeln!(writer, "{text}");
        let _ = writer.flush();
    }
}

fn json_rpc_error(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

/// Hard upper bound accepted for `limit`/`page_size` on read-only MCP tools
/// (aligned with the SQLite Service layer clamp of `1..=50_000`).
pub const MCP_MAX_LIMIT: u32 = 50_000;

const MCP_TOOL_NAMES: &[&str] = &[
    "open_source",
    "close_source",
    "list_sources",
    "list_datasets",
    "get_schema",
    "query_rows",
    "execute_sql",
    "locate_offset",
    "locate_row",
    "hex_read",
    "byte_search",
    "search_log",
    "recover_deleted",
    "decode_blob",
    "verify_audit",
];

/// Policy applied when an incoming MCP JSON-RPC line exceeds `MAX_MCP_LINE_BYTES`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OverlongLinePolicy {
    /// Fail-closed default: respond with `-32600` and terminate the stream.
    #[default]
    Disconnect,
    /// Respond with `-32600`, discard the rest of the oversized line, and continue.
    Skip,
}

pub fn run_mcp_server(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
    overlong_policy: OverlongLinePolicy,
) -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let _ = run_mcp_stream_with_policy(
        service,
        open_options,
        fast_close,
        overlong_policy,
        stdin.lock(),
        &mut writer,
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
pub fn run_mcp_stream<R: BufRead, W: Write>(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
    reader: R,
    writer: &mut W,
) -> io::Result<()> {
    run_mcp_stream_with_policy(
        service,
        open_options,
        fast_close,
        OverlongLinePolicy::Disconnect,
        reader,
        writer,
    )
}

pub fn run_mcp_stream_with_policy<R: BufRead, W: Write>(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
    overlong_policy: OverlongLinePolicy,
    mut reader: R,
    writer: &mut W,
) -> io::Result<()> {
    run_mcp_stream_with_limit(
        service,
        open_options,
        fast_close,
        overlong_policy,
        MAX_MCP_LINE_BYTES,
        &mut reader,
        writer,
    )
}

fn run_mcp_stream_with_limit<R: BufRead, W: Write>(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
    overlong_policy: OverlongLinePolicy,
    max_line_bytes: usize,
    mut reader: R,
    writer: &mut W,
) -> io::Result<()> {
    let drain_on_overlong = matches!(overlong_policy, OverlongLinePolicy::Skip);
    let mut opened: Vec<SourceId> = Vec::new();
    let mut initialized = false;
    loop {
        let line = match read_line_bounded(&mut reader, max_line_bytes, drain_on_overlong) {
            Ok(Some(Ok(l))) => l,
            Ok(Some(Err(msg))) => {
                write_json_rpc_error(writer, msg);
                match overlong_policy {
                    OverlongLinePolicy::Disconnect => break,
                    OverlongLinePolicy::Skip => continue,
                }
            }
            Ok(None) => break,
            Err(err) => {
                write_json_rpc_error(writer, format!("MCP request stream error: {err}"));
                break;
            }
        };
        if let Some(resp) = process_mcp_line(
            service,
            open_options,
            fast_close,
            &mut opened,
            &mut initialized,
            &line,
        ) {
            if let Ok(text) = serde_json::to_string(&resp) {
                let _ = writeln!(writer, "{text}");
                let _ = writer.flush();
            }
        }
    }
    for sid in opened {
        if fast_close {
            let _ = service.close_fast_on_exit(&sid);
        } else {
            let _ = service.close(&sid);
        }
    }
    Ok(())
}

pub fn process_mcp_line(
    service: &CoreService,
    open_options: &OpenCliOptions,
    default_fast_close: bool,
    opened: &mut Vec<SourceId>,
    initialized: &mut bool,
    line: &str,
) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(json_rpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };
    let Some(obj) = req.as_object() else {
        return Some(json_rpc_error(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC message must be a JSON object (batch requests are not supported)",
        ));
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(json_rpc_error(
            Value::Null,
            -32600,
            "Invalid Request: 'jsonrpc' must be \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(json_rpc_error(
            Value::Null,
            -32600,
            "Invalid Request: 'method' must be a string",
        ));
    };
    if method.is_empty() {
        return Some(json_rpc_error(
            Value::Null,
            -32600,
            "Invalid Request: 'method' must not be empty",
        ));
    }
    let id = match obj.get("id") {
        Some(Value::String(_)) | Some(Value::Number(_)) | Some(Value::Null) | None => {
            obj.get("id").cloned()
        }
        Some(_) => {
            return Some(json_rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: 'id' must be a string, number, or null",
            ));
        }
    };
    if obj
        .get("params")
        .is_some_and(|params| !params.is_object() && !params.is_array())
    {
        return Some(json_rpc_error(
            Value::Null,
            -32600,
            "Invalid Request: 'params' must be an object or array",
        ));
    }

    // Notifications (no `id` member) expect no response, including
    // `notifications/initialized` and `notifications/cancelled`.
    let req_id = id?;
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            *initialized = true;
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "futileviewer",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),
        _ if !*initialized => Some(json_rpc_error(
            req_id,
            -32002,
            format!("Server not initialized: method '{method}' requires initialize handshake"),
        )),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": mcp_tools_schema()
            }
        })),
        "tools/call" => {
            if !params.is_object() {
                return Some(json_rpc_error(
                    req_id,
                    -32602,
                    "Invalid params: tools/call 'params' must be an object",
                ));
            }
            let name = match params.get("name").and_then(Value::as_str) {
                Some(name) if MCP_TOOL_NAMES.contains(&name) => name,
                Some(other) => {
                    return Some(json_rpc_error(
                        req_id,
                        -32602,
                        format!("Invalid params: unknown tool '{other}'"),
                    ));
                }
                None => {
                    return Some(json_rpc_error(
                        req_id,
                        -32602,
                        "Invalid params: tools/call requires string 'name'",
                    ));
                }
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Some(json_rpc_error(
                    req_id,
                    -32602,
                    "Invalid params: tools/call 'arguments' must be an object",
                ));
            }
            if let Some((field, value)) = args.as_object().and_then(|a| {
                ["limit", "page_size"].into_iter().find_map(|key| {
                    a.get(key)
                        .and_then(Value::as_u64)
                        .filter(|value| *value > u64::from(MCP_MAX_LIMIT))
                        .map(|value| (key, value))
                })
            }) {
                let is_error = true;
                let payload = json!({
                    "error": format!(
                        "invalid argument: '{field}' ({value}) exceeds maximum {MCP_MAX_LIMIT}"
                    )
                });
                let text =
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error
                    }
                }));
            }
            let (is_error, payload) = call_mcp_tool(
                service,
                open_options,
                default_fast_close,
                opened,
                name,
                &args,
            );
            let text =
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            }))
        }
        other => Some(json_rpc_error(
            req_id,
            -32601,
            format!("Method not found: {other}"),
        )),
    }
}

fn call_mcp_tool(
    service: &CoreService,
    open_options: &OpenCliOptions,
    default_fast_close: bool,
    opened: &mut Vec<SourceId>,
    name: &str,
    args: &Value,
) -> (bool, Value) {
    if name == "open_source" {
        // DS-13: Enforce the tool schema whitelist so MCP clients cannot inject
        // `copy_dir`/`copyDir` (or any other session-only option) to make the
        // server write working copies into arbitrary directories.
        let Some(obj) = args.as_object() else {
            return (
                true,
                json!({ "error": "invalid argument: open_source arguments must be an object" }),
            );
        };
        if let Some(field) = ["copy_dir", "copyDir"]
            .into_iter()
            .find(|key| obj.contains_key(*key))
        {
            return (
                true,
                json!({
                    "error": format!(
                        "invalid argument: open_source does not allow '{field}'; configure --work-dir/--copy-dir when starting the server"
                    )
                }),
            );
        }
        if let Some(unknown) = obj
            .keys()
            .find(|key| !matches!(key.as_str(), "path" | "zero_copy" | "auto_link_companions"))
        {
            return (
                true,
                json!({
                    "error": format!(
                        "invalid argument: unknown argument '{unknown}' for open_source (allowed: path, zero_copy, auto_link_companions)"
                    )
                }),
            );
        }
        match obj.get("path") {
            Some(Value::String(path)) if !path.trim().is_empty() => {}
            _ => {
                return (
                    true,
                    json!({
                        "error": "invalid argument: open_source requires non-empty string 'path'"
                    }),
                );
            }
        }
    }

    // Handle tools that don't map 1:1 to a single `futileviewer-cli session` command first.
    match name {
        "list_sources" => {
            return match service.list_sources() {
                Ok(list) => (false, serde_json::to_value(list).unwrap_or(Value::Null)),
                Err(e) => (true, json!({ "error": e.to_string() })),
            };
        }
        "close_source" => {
            let fast = match session_bool_strict(args, &["fast", "fast_close"]) {
                Ok(v) => v,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            let mut forwarded = args.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("cmd".to_string(), json!("close"));
                if let Some(f) = fast {
                    obj.insert("fast".to_string(), json!(f));
                }
            }
            return forward_to_session(
                service,
                open_options,
                default_fast_close,
                opened,
                forwarded,
            );
        }
        _ => {}
    }

    let session_cmd = match name {
        "open_source" => "open",
        "close_source" => "close",
        "list_datasets" => "datasets",
        "get_schema" => "schema",
        "query_rows" => "rows",
        "execute_sql" => "sql",
        "locate_offset" => "locate_offset",
        "locate_row" => "locate_row",
        "hex_read" => "hex",
        "byte_search" => "search",
        "search_log" => "search_log",
        "recover_deleted" => "recover_deleted",
        "decode_blob" => "decode_blob",
        "verify_audit" => "verify_audit",
        other => {
            return (true, json!({ "error": format!("unknown tool: {other}") }));
        }
    };

    let mut req = args.clone();
    if let Some(obj) = req.as_object_mut() {
        obj.insert("cmd".to_string(), json!(session_cmd));
    }
    forward_to_session(service, open_options, default_fast_close, opened, req)
}

fn forward_to_session(
    service: &CoreService,
    open_options: &OpenCliOptions,
    default_fast_close: bool,
    opened: &mut Vec<SourceId>,
    req: Value,
) -> (bool, Value) {
    let line = req.to_string();
    match process_session_line(service, open_options, default_fast_close, opened, &line) {
        Some(SessionLineOutcome::Response(v)) => {
            if v.get("ok").and_then(Value::as_bool) == Some(true) {
                (false, v.get("result").cloned().unwrap_or(Value::Null))
            } else {
                let err = v
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error");
                (true, json!({ "error": err }))
            }
        }
        _ => (true, json!({ "error": "empty session response" })),
    }
}

fn mcp_tools_schema() -> Value {
    json!([
        {
            "name": "open_source",
            "description": "Open a forensic evidence file in read-only working-copy or zero-copy immutable mode.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to the evidence file." },
                    "zero_copy": { "type": "boolean", "description": "Use immutable=1 zero-copy mode." },
                    "auto_link_companions": { "type": "boolean", "description": "Link -wal/-shm/-journal companions." }
                },
                "required": ["path"]
            }
        },
        {
            "name": "close_source",
            "description": "Close an open evidence source and clean up its isolated working copy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "fast": { "type": "boolean", "description": "Skip full original-file SHA-256 re-verification on close." }
                },
                "required": ["source_id"]
            }
        },
        {
            "name": "list_sources",
            "description": "List currently open evidence sources.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_datasets",
            "description": "List datasets/tables exposed by an open source.",
            "inputSchema": {
                "type": "object",
                "properties": { "source_id": { "type": "string" } },
                "required": ["source_id"]
            }
        },
        {
            "name": "get_schema",
            "description": "Fetch column schema and forensic semantic hints for a dataset.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "dataset": { "type": "string" }
                },
                "required": ["source_id", "dataset"]
            }
        },
        {
            "name": "query_rows",
            "description": "Query paginated rows using the read-only display filter DSL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "dataset": { "type": "string" },
                    "filter": { "type": "string" },
                    "sort": { "type": ["string", "array"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50000 },
                    "page_size": { "type": "integer", "minimum": 1, "maximum": 50000 },
                    "cursor": { "type": "string" },
                    "tz_offset_secs": {
                        "type": "integer",
                        "minimum": -86400,
                        "maximum": 86400,
                        "description": "Display timezone offset in seconds for timestamp literals (default 28800)."
                    }
                },
                "required": ["source_id", "dataset"]
            }
        },
        {
            "name": "execute_sql",
            "description": "Execute a strictly read-only SELECT/PRAGMA SQL query on a SQLite source.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "sql": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50000 }
                },
                "required": ["source_id", "sql"]
            }
        },
        {
            "name": "locate_offset",
            "description": "Map a physical byte offset in a SQLite file back to page/table/region.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "offset": { "type": "integer" }
                },
                "required": ["source_id", "offset"]
            }
        },
        {
            "name": "locate_row",
            "description": "Locate the physical page and byte offset of a SQLite rowid.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "dataset": { "type": "string" },
                    "rowid": { "type": "integer" }
                },
                "required": ["source_id", "dataset", "rowid"]
            }
        },
        {
            "name": "hex_read",
            "description": "Read a bounded slice of raw bytes as hex from main or WAL target.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "target": { "type": "string", "enum": ["main", "wal"] },
                    "offset": { "type": "integer" },
                    "len": { "type": "integer" }
                },
                "required": ["source_id"]
            }
        },
        {
            "name": "byte_search",
            "description": "Search raw source or WAL bytes using text, hex pattern, or byte regex.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "target": { "type": "string", "enum": ["main", "wal"] },
                    "mode": { "type": "string", "enum": ["text", "hex", "regex"] },
                    "pattern": { "type": "string" },
                    "ignore_case": { "type": "boolean" },
                    "encodings": { "type": "array", "items": { "type": "string" } },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50000 }
                },
                "required": ["source_id", "mode", "pattern"]
            }
        },
        {
            "name": "search_log",
            "description": "Stream-search a text/log source with optional regex, case folding, and ANSI stripping.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "query": { "type": "string" },
                    "is_regex": { "type": "boolean" },
                    "ignore_case": { "type": "boolean" },
                    "strip_ansi": { "type": "boolean" },
                    "max_matches": { "type": "integer" }
                },
                "required": ["source_id", "query"]
            }
        },
        {
            "name": "recover_deleted",
            "description": "Recover deleted SQLite records and fragments from WAL old frames, freeblocks, freelist, and unallocated gaps; returns the full RecoveryReport with structured records, fragments, coverage stats, and optional query filter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "max_pages": { "type": "integer" },
                    "max_results": { "type": "integer" },
                    "query": { "type": "string", "description": "Optional case-insensitive keyword filter for fragments and recovered records." },
                    "records": { "type": "boolean", "description": "Include records_summary compatibility detail in the response." }
                },
                "required": ["source_id"]
            }
        },
        {
            "name": "decode_blob",
            "description": "Decode BLOB payloads recursively (gzip/zlib/zstd/lz4/bplist00/NSKeyedArchiver/base64/json/protobuf/cbor/msgpack) or with a compiled FileDescriptorSet (.binpb).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "blob_id": { "type": "string" },
                    "target": { "type": "string", "enum": ["main", "wal", "blob"] },
                    "max_depth": { "type": "integer" },
                    "descriptor_path": { "type": "string" },
                    "message": { "type": "string" }
                }
            }
        },
        {
            "name": "verify_audit",
            "description": "Verify the SHA-256 hash chain of sessions.jsonl in the configured work-dir.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqlCipherCliOptions;

    #[test]
    fn v05_mcp_initialize_list_and_call_read_only_tools() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_mcp_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        crate::tests::write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let opts = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let input = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"open_source","arguments":{"path":db_path.to_string_lossy()}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_audit","arguments":{}}}),
        );
        let mut out = Vec::new();
        run_mcp_stream(&service, &opts, true, input.as_bytes(), &mut out).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // Notification produces no response -> 4 lines total.
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        let tools = lines[1]["result"]["tools"].as_array().unwrap();
        assert!(tools.len() >= 15);
        assert_eq!(lines[2]["result"]["isError"], false);
        assert_eq!(lines[3]["result"]["isError"], false);
        assert!(service.list_sources().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn n52_mcp_rejects_invalid_descriptor_types_message_only_and_oversized_line() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_mcp_n52_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        crate::tests::write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let opts = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut initialized = false;
        let init_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}).to_string(),
        )
        .unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        let open_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"open_source","arguments":{"path":db_path.to_string_lossy()}}}).to_string(),
        )
        .unwrap();
        let sid_text = open_resp["result"]["content"][0]["text"].as_str().unwrap();
        let sid_val: Value = serde_json::from_str(sid_text).unwrap();
        let sid = sid_val["id"].as_str().unwrap();

        for bad_args in [
            json!({"source_id": sid, "descriptor_path": 123, "message": "x"}),
            json!({"source_id": sid, "descriptor_path": [], "message": "x"}),
            json!({"source_id": sid, "descriptor_path": "", "message": "x"}),
            json!({"source_id": sid, "message": "futileviewer.Note"}),
        ] {
            let resp = process_mcp_line(
                &service,
                &opts,
                true,
                &mut opened,
                &mut initialized,
                &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"decode_blob","arguments":bad_args}}).to_string(),
            )
            .unwrap();
            assert_eq!(
                resp["result"]["isError"], true,
                "expected error for {bad_args}, got {resp}"
            );
        }

        // Preserve non-InvalidArgument error categories without double-wrapping.
        let nf = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_datasets","arguments":{"source_id":"no-such-source"}}}).to_string(),
        )
        .unwrap();
        assert_eq!(nf["result"]["isError"], true);
        let nf_text = nf["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            !nf_text.contains("invalid argument: invalid argument:")
                && !nf_text.contains("invalid argument: not found:"),
            "error category was rewritten: {nf_text}"
        );

        // Bounded line reader rejects oversized line.
        let big = "a".repeat(64) + "\n";
        let mut cursor = std::io::Cursor::new(big.into_bytes());
        let res = read_line_bounded(&mut cursor, 16, false).unwrap().unwrap();
        assert!(res.is_err());

        // K-07: Disconnect mode must NOT attempt to drain past `max_bytes + 1` on unterminated line.
        struct TrapReader {
            emitted: usize,
        }
        impl std::io::Read for TrapReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.emitted >= 20 {
                    panic!("read_line_bounded drained past max_bytes + 1 in disconnect mode");
                }
                let n = buf.len().min(20 - self.emitted);
                buf[..n].fill(b'z');
                self.emitted += n;
                Ok(n)
            }
        }
        impl std::io::BufRead for TrapReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.emitted >= 17 {
                    panic!("fill_buf drained past max_bytes + 1 in disconnect mode");
                }
                Ok(&b"zzzzzzzzzzzzzzzzz"[self.emitted..])
            }
            fn consume(&mut self, amt: usize) {
                self.emitted += amt;
            }
        }
        let mut trap = TrapReader { emitted: 0 };
        let trap_res = read_line_bounded(&mut trap, 16, false).unwrap().unwrap();
        assert!(trap_res.is_err());
        assert_eq!(trap.emitted, 17);

        for s in opened {
            let _ = service.close_fast_on_exit(&s);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v04_mcp_overlong_line_policy_disconnect_vs_skip() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_mcp_v04_policy_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let opts = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let input = format!(
            "{}\n{}\n",
            "x".repeat(64),
            json!({"jsonrpc": "2.0", "id": 9, "method": "ping"})
        );

        let mut out_disc = Vec::new();
        run_mcp_stream_with_limit(
            &service,
            &opts,
            true,
            OverlongLinePolicy::Disconnect,
            48,
            std::io::Cursor::new(input.as_bytes()),
            &mut out_disc,
        )
        .unwrap();
        let disc_lines: Vec<Value> = String::from_utf8(out_disc)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(disc_lines.len(), 1);
        assert_eq!(disc_lines[0]["error"]["code"], -32600);

        let mut out_skip = Vec::new();
        run_mcp_stream_with_limit(
            &service,
            &opts,
            true,
            OverlongLinePolicy::Skip,
            48,
            std::io::Cursor::new(input.as_bytes()),
            &mut out_skip,
        )
        .unwrap();
        let skip_lines: Vec<Value> = String::from_utf8(out_skip)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(skip_lines.len(), 2);
        assert_eq!(skip_lines[0]["error"]["code"], -32600);
        assert_eq!(skip_lines[1]["id"], 9);
        assert!(skip_lines[1]["result"].is_object());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds13_mcp_open_source_rejects_copy_dir_and_unknown_arguments() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_mcp_ds13_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        crate::tests::write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let opts = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut initialized = false;
        let init_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}).to_string(),
        )
        .unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        let evil_copy_dir = dir.join("evil_copy_dir");
        let evil_copy_dir_camel = dir.join("evil_copyDir");
        let cases = [
            (
                json!({
                    "path": db_path.to_string_lossy(),
                    "copy_dir": evil_copy_dir.to_string_lossy(),
                }),
                "copy_dir",
            ),
            (
                json!({
                    "path": db_path.to_string_lossy(),
                    "copyDir": evil_copy_dir_camel.to_string_lossy(),
                }),
                "copyDir",
            ),
            (
                json!({
                    "path": db_path.to_string_lossy(),
                    "unknown_field": true,
                }),
                "unknown argument",
            ),
        ];
        for (args, expected) in cases {
            let resp = process_mcp_line(
                &service,
                &opts,
                true,
                &mut opened,
                &mut initialized,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": "open_source", "arguments": args }
                })
                .to_string(),
            )
            .unwrap();
            assert_eq!(
                resp["result"]["isError"], true,
                "expected rejection: {resp}"
            );
            let text = resp["result"]["content"][0]["text"].as_str().unwrap();
            assert!(
                text.contains(expected),
                "expected error to mention {expected}, got {text}"
            );
        }
        assert!(service.list_sources().unwrap().is_empty());
        assert!(opened.is_empty());
        assert!(!evil_copy_dir.exists());
        assert!(!evil_copy_dir_camel.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glm29_mcp_query_rows_passes_tz_offset_secs_and_validates_range() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_mcp_glm29_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        crate::tests::write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let opts = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut initialized = false;
        let init_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}).to_string(),
        )
        .unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        let open_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "open_source", "arguments": { "path": db_path.to_string_lossy() } }
            })
            .to_string(),
        )
        .unwrap();
        let open_text = open_resp["result"]["content"][0]["text"].as_str().unwrap();
        let open_val: Value = serde_json::from_str(open_text).unwrap();
        let sid = open_val["id"].as_str().unwrap();

        let ok_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "query_rows",
                    "arguments": {
                        "source_id": sid,
                        "dataset": "notes",
                        "limit": 2,
                        "tz_offset_secs": -3600
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(ok_resp["result"]["isError"], false, "{ok_resp}");

        let bad_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
            &mut initialized,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "query_rows",
                    "arguments": {
                        "source_id": sid,
                        "dataset": "notes",
                        "tz_offset_secs": 86401
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(bad_resp["result"]["isError"], true, "{bad_resp}");
        let bad_text = bad_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            bad_text.contains("tz_offset"),
            "expected tz_offset range error, got {bad_text}"
        );

        for source in opened {
            let _ = service.close_fast_on_exit(&source);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glm28_mcp_strict_jsonrpc_and_initialize_state_machine() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_mcp_glm28_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        crate::tests::write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let opts = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut initialized = false;
        {
            let mut call = |line: &str| {
                process_mcp_line(&service, &opts, true, &mut opened, &mut initialized, line)
            };

            // Before initialize: tools/list and tools/call are rejected with -32002.
            let list_before =
                call(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string())
                    .expect("tools/list before initialize must return an error response");
            assert_eq!(list_before["error"]["code"], -32002, "{list_before}");
            let call_before = call(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_sources","arguments":{}}}).to_string(),
        )
        .expect("tools/call before initialize must return an error response");
            assert_eq!(call_before["error"]["code"], -32002, "{call_before}");

            // Malformed requests return -32700 / -32600 and are never silently dropped.
            let parse_err = call("{not valid json").unwrap();
            assert_eq!(parse_err["error"]["code"], -32700);
            for raw in [
                json!([{"jsonrpc":"2.0","id":1,"method":"ping"}]).to_string(),
                json!({"id":1,"method":"ping"}).to_string(),
                json!({"jsonrpc":"1.0","id":1,"method":"ping"}).to_string(),
                json!({"jsonrpc":2.0,"id":1,"method":"ping"}).to_string(),
                json!("non-object").to_string(),
                json!(42).to_string(),
                json!({"jsonrpc":"2.0","id":1}).to_string(),
                json!({"jsonrpc":"2.0","id":1,"method":123}).to_string(),
                json!({"jsonrpc":"2.0","id":true,"method":"ping"}).to_string(),
                json!({"jsonrpc":"2.0","id":{},"method":"ping"}).to_string(),
                json!({"jsonrpc":"2.0","id":1,"method":"ping","params":123}).to_string(),
                // Malformed notification must still produce -32600.
                json!({"jsonrpc":"2.0","method":123}).to_string(),
            ] {
                let resp = call(&raw).expect("malformed request must return an error response");
                assert_eq!(resp["error"]["code"], -32600, "raw={raw} resp={resp}");
                assert_eq!(resp["id"], Value::Null);
            }

            // Valid initialize handshake, notification produces no response.
            let init_resp = call(
                &json!({"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}).to_string(),
            )
            .unwrap();
            assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
            assert!(call(
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string()
            )
            .is_none());

            let list_after =
                call(&json!({"jsonrpc":"2.0","id":11,"method":"tools/list"}).to_string()).unwrap();
            assert!(list_after["result"]["tools"]
                .as_array()
                .is_some_and(|t| t.len() >= 15));

            // Unknown tool name returns JSON-RPC -32602, not an isError tool result.
            let unknown = call(
            &json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}).to_string(),
        )
        .unwrap();
            assert_eq!(unknown["error"]["code"], -32602, "{unknown}");
            assert!(unknown.get("result").is_none());

            // Known tool call works after handshake.
            let open_resp = call(
            &json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"open_source","arguments":{"path":db_path.to_string_lossy()}}}).to_string(),
        )
        .unwrap();
            assert_eq!(open_resp["result"]["isError"], false, "{open_resp}");
        }

        for source in &opened {
            let _ = service.close_fast_on_exit(source);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glm10_mcp_limit_schema_maximum_and_entry_rejection() {
        let tools = mcp_tools_schema();
        let tools = tools.as_array().unwrap();
        for tool_name in ["query_rows", "execute_sql", "byte_search"] {
            let tool = tools
                .iter()
                .find(|tool| tool["name"] == tool_name)
                .expect("tool present");
            assert_eq!(
                tool["inputSchema"]["properties"]["limit"]["maximum"], 50000,
                "limit schema for {tool_name}: {tool}"
            );
        }
        let query_rows = tools
            .iter()
            .find(|tool| tool["name"] == "query_rows")
            .unwrap();
        assert_eq!(
            query_rows["inputSchema"]["properties"]["page_size"]["maximum"],
            50000
        );

        let dir = std::env::temp_dir().join(format!(
            "futileviewer_mcp_glm10_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        crate::tests::write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let opts = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut initialized = false;
        {
            let mut call = |line: &str| {
                process_mcp_line(&service, &opts, true, &mut opened, &mut initialized, line)
            };
            let init_resp = call(
                &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            )
            .unwrap();
            assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
            let open_resp = call(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"open_source","arguments":{"path":db_path.to_string_lossy()}}}).to_string(),
        )
        .unwrap();
            let open_text = open_resp["result"]["content"][0]["text"].as_str().unwrap();
            let open_val: Value = serde_json::from_str(open_text).unwrap();
            let sid = open_val["id"].as_str().unwrap();

            for (id, name, args) in [
                (
                    3,
                    "query_rows",
                    json!({"source_id": sid, "dataset": "notes", "limit": 50_001}),
                ),
                (
                    4,
                    "query_rows",
                    json!({"source_id": sid, "dataset": "notes", "page_size": 50_001}),
                ),
                (
                    5,
                    "execute_sql",
                    json!({"source_id": sid, "sql": "SELECT 1", "limit": 50_001}),
                ),
            ] {
                let resp = call(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": args}
                    })
                    .to_string(),
                )
                .unwrap();
                assert_eq!(resp["result"]["isError"], true, "{resp}");
                let text = resp["result"]["content"][0]["text"].as_str().unwrap();
                assert!(
                    text.contains("50000") && text.contains("maximum"),
                    "expected maximum error, got {text}"
                );
            }
        }
        for source in &opened {
            let _ = service.close_fast_on_exit(source);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glm25_skip_overlong_drain_stops_at_byte_budget() {
        struct EndlessReader {
            consumed: usize,
        }
        impl std::io::Read for EndlessReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b'z');
                self.consumed += buf.len();
                Ok(buf.len())
            }
        }
        impl BufRead for EndlessReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                static CHUNK: [u8; 64] = [b'z'; 64];
                Ok(&CHUNK)
            }
            fn consume(&mut self, amt: usize) {
                self.consumed += amt;
            }
        }
        let mut reader = EndlessReader { consumed: 0 };
        let err = read_line_bounded_with_limits(&mut reader, 16, true, 100, "test")
            .expect_err("drain must stop when exceeding byte budget");
        assert!(
            err.to_string().contains("drain exceeded"),
            "unexpected error: {err}"
        );
        assert!(
            reader.consumed <= 17 + 100,
            "drained more than budget allows: {}",
            reader.consumed
        );
    }
}
