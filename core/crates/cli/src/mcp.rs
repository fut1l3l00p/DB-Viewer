//! Lightweight, strictly read-only stdio MCP (Model Context Protocol) server.
//!
//! Speaks newline-delimited JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`)
//! over stdin/stdout, delegating all forensic operations directly to
//! `CoreService` with the same strict argument validation as `futileviewer-cli session`.

use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;

use futileviewer_core::CoreService;
use futileviewer_service::{Service, ServiceError, SourceId};
use serde_json::{json, Value};

use crate::{
    parse_session_target, process_session_line, session_bool_strict, session_string_strict,
    OpenCliOptions, SessionLineOutcome,
};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// Hard cap on a single newline-delimited JSON-RPC request line (32 MiB, N-52).
pub const MAX_MCP_LINE_BYTES: usize = 32 * 1024 * 1024;

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<Result<String, String>>> {
    let mut buf = Vec::new();
    let n = (&mut *reader)
        .take((max_bytes as u64).saturating_add(1))
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes && !(buf.len() == max_bytes + 1 && buf.last() == Some(&b'\n')) {
        // Drain rest of oversized line without buffering unbounded memory.
        if buf.last() != Some(&b'\n') {
            let mut sink = [0u8; 8192];
            loop {
                let got = reader.read(&mut sink)?;
                if got == 0 || sink[..got].contains(&b'\n') {
                    break;
                }
            }
        }
        return Ok(Some(Err(format!(
            "MCP request line exceeds maximum allowed size ({max_bytes} bytes)"
        ))));
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(Some(Ok(s))),
        Err(e) => Ok(Some(Err(format!("invalid UTF-8 in MCP request line: {e}")))),
    }
}

pub fn run_mcp_server(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
) -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let _ = run_mcp_stream(service, open_options, fast_close, stdin.lock(), &mut writer);
    ExitCode::SUCCESS
}

pub fn run_mcp_stream<R: BufRead, W: Write>(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
    mut reader: R,
    writer: &mut W,
) -> io::Result<()> {
    let mut opened: Vec<SourceId> = Vec::new();
    loop {
        let line = match read_line_bounded(&mut reader, MAX_MCP_LINE_BYTES) {
            Ok(Some(Ok(l))) => l,
            Ok(Some(Err(msg))) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": msg }
                });
                if let Ok(text) = serde_json::to_string(&err_resp) {
                    let _ = writeln!(writer, "{text}");
                    let _ = writer.flush();
                }
                break;
            }
            Ok(None) | Err(_) => break,
        };
        if let Some(resp) = process_mcp_line(service, open_options, fast_close, &mut opened, &line)
        {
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
    line: &str,
) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            }));
        }
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    // Notifications have no `id` and expect no response.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => Some(json!({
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
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": mcp_tools_schema()
            }
        })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "tools/call 'arguments' must be an object" }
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
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        })),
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
    // Handle tools that don't map 1:1 to a single `futileviewer-cli session` command first.
    match name {
        "list_sources" => {
            return match service.list_sources() {
                Ok(list) => (false, serde_json::to_value(list).unwrap_or(Value::Null)),
                Err(e) => (true, json!({ "error": e.to_string() })),
            };
        }
        "decode_blob" => {
            let desc_opt = match session_string_strict(args, &["descriptor_path", "descriptor"]) {
                Ok(v) => v,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            let msg_opt = match session_string_strict(args, &["message", "message_name"]) {
                Ok(v) => v,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            if let Some(desc_path) = desc_opt {
                if desc_path.trim().is_empty() {
                    return (
                        true,
                        json!({
                            "error": ServiceError::InvalidArgument(
                                "'descriptor_path' must not be empty".to_string()
                            )
                            .to_string()
                        }),
                    );
                }
                let msg_name = match msg_opt {
                    Some(m) if !m.trim().is_empty() => m,
                    _ => {
                        return (
                            true,
                            json!({
                                "error": ServiceError::InvalidArgument(
                                    "'message' is required when 'descriptor_path' is specified"
                                        .to_string()
                                )
                                .to_string()
                            }),
                        )
                    }
                };
                let sid = match session_string_strict(args, &["source_id"]) {
                    Ok(Some(s)) => SourceId::new(s),
                    Ok(None) => SourceId::new(""),
                    Err(e) => return (true, json!({ "error": e.to_string() })),
                };
                let target = match session_string_strict(args, &["blob_id", "blobId"]) {
                    Ok(Some(blob_id)) => futileviewer_service::RawTarget::Blob(
                        futileviewer_service::BlobRefId::new(blob_id),
                    ),
                    Ok(None) => match parse_session_target(args, &sid) {
                        Ok(t) => t,
                        Err(e) => return (true, json!({ "error": e.to_string() })),
                    },
                    Err(e) => return (true, json!({ "error": e.to_string() })),
                };
                return match service.decode_blob_with_descriptor(
                    &target,
                    std::path::Path::new(&desc_path),
                    &msg_name,
                ) {
                    Ok(nodes) => (false, serde_json::to_value(nodes).unwrap_or(Value::Null)),
                    Err(e) => (true, json!({ "error": e.to_string() })),
                };
            } else if msg_opt.is_some() {
                return (
                    true,
                    json!({
                        "error": ServiceError::InvalidArgument(
                            "'descriptor_path' is required when 'message' is specified".to_string()
                        )
                        .to_string()
                    }),
                );
            }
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
                    "limit": { "type": "integer" },
                    "cursor": { "type": "string" }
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
                    "limit": { "type": "integer" }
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
                    "limit": { "type": "integer" }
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
            "description": "Recover deleted SQLite records and fragments from WAL old frames, freeblocks, freelist, and unallocated gaps.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string" },
                    "max_pages": { "type": "integer" },
                    "max_results": { "type": "integer" }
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
        let open_resp = process_mcp_line(
            &service,
            &opts,
            true,
            &mut opened,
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
        let res = read_line_bounded(&mut cursor, 16).unwrap().unwrap();
        assert!(res.is_err());

        for s in opened {
            let _ = service.close_fast_on_exit(&s);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
