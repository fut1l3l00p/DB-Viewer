//! Minimal M1 debug CLI (`fdbv`) for ForensicDB Viewer.
//!
//! Every command opens an evidence source through the core service, runs one
//! read-only operation, and always closes the source before exit so the
//! original evidence is verified.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use forensic_db_core::CoreService;
use forensic_db_service::{
    BlobExportMode, ByteSearchHit, ByteSearchMode, DatasetId, DatasetSchema, DatasetSummary,
    ExportFormat, ExportOptions, ExportResult, FilterValidation, OpenMode, PageResult, QueryRequest,
    RawTarget, RowData, SearchId, Service, ServiceError, SourceInfo, TreeNode, ViewMode,
};

#[derive(Parser, Debug)]
#[command(name = "fdbv", version, about = "ForensicDB Viewer debug CLI")]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    /// Base directory for working copies, blobs and the session log.
    #[arg(long, global = true)]
    work_dir: Option<PathBuf>,
    /// Open the original file directly with immutable=1 (no working copy).
    #[arg(long, global = true)]
    zero_copy: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Show source metadata and hash state.
    Info { path: String },
    /// List datasets (tables/views/plist root/raw fallback).
    Datasets {
        path: String,
        #[arg(long, value_enum)]
        view: Option<ViewArg>,
    },
    /// Show the dataset schema.
    Schema { path: String, dataset: String },
    /// Fetch a page of rows from a dataset.
    Rows {
        path: String,
        dataset: String,
        #[arg(long, default_value_t = 20)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, value_enum)]
        view: Option<ViewArg>,
        /// Filter expression (DSL) applied to the dataset.
        #[arg(long)]
        filter: Option<String>,
        /// Display timezone offset in seconds for timestamp literals.
        #[arg(long, default_value_t = 28_800)]
        tz_offset: i32,
    },
    /// Validate a filter expression against a dataset schema.
    ValidateFilter {
        path: String,
        dataset: String,
        expr: String,
    },
    /// Show the tree view of a source.
    Tree { path: String },
    /// Read raw bytes from the main evidence file.
    Hex {
        path: String,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = 256)]
        len: usize,
    },
    /// Search bytes in the working copy main file, WAL, or a BLOB.
    Search {
        path: String,
        #[arg(long, num_args = 1.., conflicts_with_all = ["hex", "regex"])]
        text: Option<Vec<String>>,
        #[arg(long, num_args = 1.., conflicts_with_all = ["text", "regex"])]
        hex: Option<Vec<String>>,
        #[arg(long, num_args = 1.., conflicts_with_all = ["text", "hex"])]
        regex: Option<Vec<String>>,
        /// Comma-separated encodings for text search (e.g. utf-8,utf-16le).
        #[arg(long)]
        encodings: Option<String>,
        #[arg(long)]
        ignore_case: bool,
        #[arg(long, value_enum, default_value_t = TargetArg::Main)]
        target: TargetArg,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Export all rows of a filtered dataset query to CSV or JSON Lines.
    Export {
        path: String,
        dataset: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = FormatArg::Csv)]
        format: FormatArg,
        #[arg(long, value_enum, default_value_t = BlobModeArg::Hex)]
        blob_mode: BlobModeArg,
        #[arg(long, num_args = 1..)]
        filter: Option<Vec<String>>,
        #[arg(long, default_value_t = 28_800)]
        tz_offset: i32,
    },
    /// Execute a read-only SQL query against a SQLite database.
    Sql {
        path: String,
        sql: String,
        #[arg(long, default_value_t = 500)]
        limit: u32,
    },
    /// Map a raw file byte offset to its SQLite page, region, and table.
    LocateOffset { path: String, offset: u64 },
    /// Walk a SQLite Table B-Tree to locate the physical page and byte offset of a rowid.
    LocateRow {
        path: String,
        dataset: String,
        rowid: i64,
    },
    /// Scan SQLite freelist/freeblock/unallocated space for deleted text fragments.
    RecoverDeleted {
        path: String,
        #[arg(long, default_value_t = 512)]
        max_pages: u32,
        #[arg(long, default_value_t = 500)]
        max_results: usize,
    },
    /// Run recursive BLOB/Protobuf/compression decode chain on a file.
    DecodeBlob {
        path: String,
        #[arg(long, default_value_t = 4)]
        max_depth: u32,
    },
    /// Match built-in declarative App semantic profiles against a SQLite database.
    Profiles { path: String },
    /// Decrypt an AES-128-CFB encrypted MMKV file (using `.crc` IV or explicit 16-byte hex IV).
    MmkvDecrypt {
        path: PathBuf,
        #[arg(long)]
        key: String,
        #[arg(long)]
        iv_hex: Option<String>,
    },
    /// List built-in SQLCipher parameter presets.
    SqlcipherPresets,
    /// Discover installed out-of-process JSON-RPC 2.0 plugins.
    PluginList { plugins_dir: PathBuf },
    /// Invoke an out-of-process plugin over bidirectional JSON-RPC 2.0.
    PluginCall {
        plugins_dir: PathBuf,
        plugin_id: String,
        method: String,
        #[arg(long, default_value = "{}")]
        params_json: String,
    },
    /// Verify the SHA-256 hash chain of `sessions.jsonl` in `--work-dir`.
    VerifyAudit,
    /// Interactive / scriptable JSONL session mode (one JSON command per stdin line).
    Session,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TargetArg {
    Main,
    Wal,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FormatArg {
    Csv,
    Jsonl,
}

impl FormatArg {
    fn into_format(self) -> ExportFormat {
        match self {
            Self::Csv => ExportFormat::Csv,
            Self::Jsonl => ExportFormat::JsonLines,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BlobModeArg {
    Hex,
    Base64,
    Skip,
}

impl BlobModeArg {
    fn into_blob_mode(self) -> BlobExportMode {
        match self {
            Self::Hex => BlobExportMode::Hex,
            Self::Base64 => BlobExportMode::Base64,
            Self::Skip => BlobExportMode::Skip,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ViewArg {
    #[value(name = "main-with-wal")]
    MainWithWal,
    #[value(name = "main-only")]
    MainOnly,
}

impl ViewArg {
    fn into_view_mode(self) -> ViewMode {
        match self {
            Self::MainWithWal => ViewMode::MainWithWal,
            Self::MainOnly => ViewMode::MainOnly,
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Output {
    Info(SourceInfo),
    Datasets(Vec<DatasetSummary>),
    Schema(DatasetSchema),
    Rows(PageResult<RowData>),
    Filter(FilterValidation),
    Tree(TreeNode),
    Hex {
        source_id: String,
        offset: u64,
        len: usize,
        size: u64,
        hex: String,
    },
    Search {
        search_id: SearchId,
        page: PageResult<ByteSearchHit>,
    },
    Export(ExportResult),
    Json(serde_json::Value),
}

fn command_path(command: &Command) -> Option<&str> {
    match command {
        Command::Info { path }
        | Command::Datasets { path, .. }
        | Command::Schema { path, .. }
        | Command::Rows { path, .. }
        | Command::ValidateFilter { path, .. }
        | Command::Tree { path }
        | Command::Hex { path, .. }
        | Command::Search { path, .. }
        | Command::Export { path, .. }
        | Command::Sql { path, .. }
        | Command::LocateOffset { path, .. }
        | Command::LocateRow { path, .. }
        | Command::RecoverDeleted { path, .. }
        | Command::DecodeBlob { path, .. }
        | Command::Profiles { path } => Some(path.as_str()),
        Command::MmkvDecrypt { .. }
        | Command::SqlcipherPresets
        | Command::PluginList { .. }
        | Command::PluginCall { .. }
        | Command::VerifyAudit
        | Command::Session => None,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let service = match CoreService::new(cli.work_dir.clone()) {
        Ok(service) => service,
        Err(error) => return report_error(cli.json, &error),
    };

    if matches!(cli.command, Command::Session) {
        return run_jsonl_session(&service, cli.work_dir.as_ref(), cli.zero_copy);
    }

    let Some(path) = command_path(&cli.command) else {
        return match run_standalone_command(&service, &cli.command) {
            Ok(output) => match print_output(&output, cli.json) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => report_error(cli.json, &error),
            },
            Err(error) => report_error(cli.json, &error),
        };
    };
    let copy_dir = cli
        .work_dir
        .as_ref()
        .map(|dir| dir.to_string_lossy().into_owned());
    let mode = if cli.zero_copy {
        OpenMode::ZeroCopyImmutable
    } else {
        OpenMode::WorkingCopy { copy_dir }
    };
    let info = match service.open(path, mode) {
        Ok(info) => info,
        Err(error) => return report_error(cli.json, &error),
    };

    let operation = run_command(&service, &info, &cli.command);
    let close_result = service.close(&info.id);

    match operation {
        Ok(output) => match close_result {
            Ok(()) => match print_output(&output, cli.json) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => report_error(cli.json, &error),
            },
            Err(error) => report_error(cli.json, &error),
        },
        Err(error) => {
            if let Err(close_error) = close_result {
                if cli.json {
                    let payload = serde_json::json!({
                        "operation_error": error,
                        "close_error": close_error,
                    });
                    match serde_json::to_string_pretty(&payload) {
                        Ok(text) => eprintln!("{text}"),
                        Err(_) => {
                            eprintln!("operation failed: {error}; close failed: {close_error}")
                        }
                    }
                } else {
                    eprintln!("operation failed: {error}; close failed: {close_error}");
                }
            } else {
                return report_error(cli.json, &error);
            }
            ExitCode::from(1)
        }
    }
}

fn run_command(
    service: &CoreService,
    info: &SourceInfo,
    command: &Command,
) -> Result<Output, ServiceError> {
    match command {
        Command::Info { .. } => {
            service.wait_hash(&info.id)?;
            let sources = service.list_sources()?;
            let refreshed = sources
                .into_iter()
                .find(|source| source.id == info.id)
                .ok_or_else(|| {
                    ServiceError::Internal("opened source missing from source list".to_string())
                })?;
            Ok(Output::Info(refreshed))
        }
        Command::Datasets { view, .. } => {
            apply_view(service, info, *view)?;
            Ok(Output::Datasets(service.list_datasets(&info.id)?))
        }
        Command::Schema { dataset, .. } => Ok(Output::Schema(
            service.schema(&info.id, &DatasetId::new(dataset.clone()))?,
        )),
        Command::Rows {
            dataset,
            limit,
            cursor,
            view,
            filter,
            tz_offset,
            ..
        } => {
            apply_view(service, info, *view)?;
            let query_id = service.query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new(dataset.clone()),
                filter: filter.clone(),
                sort: Vec::new(),
                page_size: Some(*limit),
                tz_offset_secs: Some(*tz_offset),
            })?;
            let page = service.fetch(&query_id, cursor.clone(), *limit)?;
            Ok(Output::Rows(page))
        }
        Command::ValidateFilter { dataset, expr, .. } => Ok(Output::Filter(
            service.validate_filter(expr, &info.id, &DatasetId::new(dataset.clone()))?,
        )),
        Command::Tree { .. } => {
            let datasets = service.list_datasets(&info.id)?;
            let first = datasets
                .first()
                .ok_or_else(|| ServiceError::NotFound("source exposes no datasets".to_string()))?;
            Ok(Output::Tree(service.get_tree(&info.id, &first.id)?))
        }
        Command::Hex { offset, len, .. } => {
            let target = RawTarget::SourceMain(info.id.clone());
            let size = service.raw_size(&target)?;
            let bytes = service.raw_read(&target, *offset, *len)?;
            Ok(Output::Hex {
                source_id: info.id.to_string(),
                offset: *offset,
                len: bytes.len(),
                size,
                hex: encode_hex(&bytes),
            })
        }
        Command::Search {
            text,
            hex,
            regex,
            encodings,
            ignore_case,
            target,
            limit,
            ..
        } => {
            let mode = match (text, hex, regex) {
                (Some(parts), None, None) => {
                    let pattern = parts.join(" ");
                    let encodings = match encodings {
                        Some(raw) => raw
                            .split(',')
                            .map(str::trim)
                            .filter(|item| !item.is_empty())
                            .map(str::to_string)
                            .collect::<Vec<_>>(),
                        None => vec!["utf-8".to_string()],
                    };
                    ByteSearchMode::Text {
                        pattern,
                        encodings,
                        ascii_case_insensitive: *ignore_case,
                    }
                }
                (None, Some(parts), None) => ByteSearchMode::HexPattern {
                    pattern: parts.join(" "),
                },
                (None, None, Some(parts)) => {
                    let mut pattern = parts.join(" ");
                    if *ignore_case && !pattern.starts_with("(?") {
                        pattern = format!("(?i){pattern}");
                    }
                    ByteSearchMode::ByteRegex {
                        pattern,
                        max_match_len: 4096,
                    }
                }
                _ => {
                    return Err(ServiceError::InvalidArgument(
                        "exactly one of --text, --hex, or --regex is required".to_string(),
                    ))
                }
            };
            let raw_target = match target {
                TargetArg::Main => RawTarget::SourceMain(info.id.clone()),
                TargetArg::Wal => RawTarget::SourceWal(info.id.clone()),
            };
            let search_id = service.byte_search(&raw_target, mode)?;
            let page = service.search_hits(&search_id, 0, *limit)?;
            Ok(Output::Search { search_id, page })
        }
        Command::Export {
            dataset,
            out,
            format,
            blob_mode,
            filter,
            tz_offset,
            ..
        } => {
            let filter_text = filter.as_ref().map(|parts| parts.join(" "));
            let query_id = service.query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new(dataset.clone()),
                filter: filter_text,
                sort: Vec::new(),
                page_size: None,
                tz_offset_secs: Some(*tz_offset),
            })?;
            let options = ExportOptions {
                output_path: Some(out.to_string_lossy().into_owned()),
                include_metadata_header: false,
                include_decoded_timestamps: true,
                timezone: format!("UTC{}", offset_label(*tz_offset)),
                blob_mode: blob_mode.into_blob_mode(),
                limit: None,
            };
            let result = service.export(&query_id, format.into_format(), options)?;
            Ok(Output::Export(result))
        }
        Command::Sql { sql, limit, .. } => {
            let res = service.execute_sql(&info.id, sql, *limit)?;
            Ok(Output::Json(serde_json::to_value(res)?))
        }
        Command::LocateOffset { offset, .. } => {
            let res = service.locate_offset(&info.id, *offset)?;
            Ok(Output::Json(serde_json::to_value(res)?))
        }
        Command::LocateRow { dataset, rowid, .. } => {
            let res = service.locate_row(&info.id, dataset, *rowid)?;
            Ok(Output::Json(serde_json::to_value(res)?))
        }
        Command::RecoverDeleted {
            max_pages,
            max_results,
            ..
        } => {
            let report = service.recover_deleted_report(&info.id, *max_pages, *max_results)?;
            let truncated = report.truncated_pages || report.truncated_results || report.wal_truncated;
            let mut val = serde_json::to_value(&report)?;
            if let Some(obj) = val.as_object_mut() {
                // Backward-compatibility fields for pre-v0.3.2 CLI JSON consumers.
                obj.insert("source_id".to_string(), serde_json::json!(info.id));
                obj.insert("max_pages_budget".to_string(), serde_json::json!(max_pages));
                obj.insert("truncated".to_string(), serde_json::json!(truncated));
            }
            Ok(Output::Json(val))
        }
        Command::DecodeBlob { max_depth, .. } => {
            let nodes = service.decode_blob(&RawTarget::SourceMain(info.id.clone()), *max_depth)?;
            Ok(Output::Json(serde_json::to_value(nodes)?))
        }
        Command::Profiles { .. } => {
            let profiles = service.match_app_profiles(&info.id)?;
            Ok(Output::Json(serde_json::to_value(profiles)?))
        }
        Command::MmkvDecrypt { .. }
        | Command::SqlcipherPresets
        | Command::PluginList { .. }
        | Command::PluginCall { .. }
        | Command::VerifyAudit
        | Command::Session => unreachable!("handled before source open"),
    }
}

fn run_standalone_command(service: &CoreService, command: &Command) -> Result<Output, ServiceError> {
    match command {
        Command::SqlcipherPresets => {
            let presets = service.sqlcipher_presets();
            Ok(Output::Json(serde_json::to_value(presets)?))
        }
        Command::MmkvDecrypt { path, key, iv_hex } => {
            let records = service.decrypt_mmkv(path, key, iv_hex.as_deref())?;
            let items: Vec<serde_json::Value> = records
                .into_iter()
                .map(|r| {
                    serde_json::json!({
                        "key": r.key,
                        "value_utf8": String::from_utf8_lossy(&r.value),
                        "value_hex": encode_hex(&r.value),
                        "value_len": r.value.len(),
                        "raw_offset": r.raw_offset,
                        "is_historical": r.is_historical,
                    })
                })
                .collect();
            Ok(Output::Json(serde_json::json!({
                "record_count": items.len(),
                "records": items,
            })))
        }
        Command::PluginList { plugins_dir } => {
            let list = service.list_plugins(plugins_dir);
            Ok(Output::Json(serde_json::to_value(list)?))
        }
        Command::PluginCall {
            plugins_dir,
            plugin_id,
            method,
            params_json,
        } => {
            let params: serde_json::Value = serde_json::from_str(params_json).map_err(|e| {
                ServiceError::InvalidArgument(format!("invalid --params-json: {e}"))
            })?;
            let res = service.call_plugin(plugins_dir, plugin_id, method, params)?;
            Ok(Output::Json(res))
        }
        Command::VerifyAudit => {
            let report = service.verify_session_chain()?;
            Ok(Output::Json(serde_json::to_value(report)?))
        }
        _ => unreachable!("handled via source-open path"),
    }
}

fn run_jsonl_session(
    service: &CoreService,
    work_dir: Option<&PathBuf>,
    zero_copy: bool,
) -> ExitCode {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let copy_dir = work_dir.map(|d| d.to_string_lossy().into_owned());
    let mut opened: Vec<forensic_db_service::SourceId> = Vec::new();

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<serde_json::Value>(trimmed) {
            Err(e) => serde_json::json!({ "ok": false, "error": format!("invalid json: {e}") }),
            Ok(req) => {
                let id = req.get("id").cloned();
                let cmd = req.get("cmd").and_then(serde_json::Value::as_str).unwrap_or("");
                let result: Result<serde_json::Value, ServiceError> = match cmd {
                    "open" => {
                        let path = req.get("path").and_then(serde_json::Value::as_str).unwrap_or("");
                        let mode = if zero_copy {
                            OpenMode::ZeroCopyImmutable
                        } else {
                            OpenMode::WorkingCopy { copy_dir: copy_dir.clone() }
                        };
                        service.open(path, mode).and_then(|info| {
                            opened.push(info.id.clone());
                            Ok(serde_json::to_value(info)?)
                        })
                    }
                    "close" => {
                        let sid = req.get("source_id").and_then(serde_json::Value::as_str).unwrap_or("");
                        let sid = forensic_db_service::SourceId::new(sid.to_string());
                        opened.retain(|existing| existing != &sid);
                        service.close(&sid).map(|()| serde_json::json!({ "closed": true }))
                    }
                    "datasets" => {
                        let sid = forensic_db_service::SourceId::new(
                            req.get("source_id").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                        );
                        service.list_datasets(&sid).and_then(|v| Ok(serde_json::to_value(v)?))
                    }
                    "sql" => {
                        let sid = forensic_db_service::SourceId::new(
                            req.get("source_id").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                        );
                        let sql = req.get("sql").and_then(serde_json::Value::as_str).unwrap_or("");
                        let limit = req.get("limit").and_then(serde_json::Value::as_u64).unwrap_or(500) as u32;
                        service.execute_sql(&sid, sql, limit).and_then(|v| Ok(serde_json::to_value(v)?))
                    }
                    "locate_offset" => {
                        let sid = forensic_db_service::SourceId::new(
                            req.get("source_id").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                        );
                        let offset = req.get("offset").and_then(serde_json::Value::as_u64).unwrap_or(0);
                        service.locate_offset(&sid, offset).and_then(|v| Ok(serde_json::to_value(v)?))
                    }
                    "locate_row" => {
                        let sid = forensic_db_service::SourceId::new(
                            req.get("source_id").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                        );
                        let dataset = req.get("dataset").and_then(serde_json::Value::as_str).unwrap_or("");
                        let rowid = req.get("rowid").and_then(serde_json::Value::as_i64).unwrap_or(0);
                        service.locate_row(&sid, dataset, rowid).and_then(|v| Ok(serde_json::to_value(v)?))
                    }
                    "recover_deleted" => {
                        let sid = forensic_db_service::SourceId::new(
                            req.get("source_id").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                        );
                        let max_pages = req.get("max_pages").and_then(serde_json::Value::as_u64).unwrap_or(512) as u32;
                        let max_results = req.get("max_results").and_then(serde_json::Value::as_u64).unwrap_or(500) as usize;
                        service.recover_deleted(&sid, max_pages, max_results).and_then(|v| Ok(serde_json::to_value(v)?))
                    }
                    "profiles" => {
                        let sid = forensic_db_service::SourceId::new(
                            req.get("source_id").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
                        );
                        service.match_app_profiles(&sid).and_then(|v| Ok(serde_json::to_value(v)?))
                    }
                    "verify_audit" => service.verify_session_chain().and_then(|v| Ok(serde_json::to_value(v)?)),
                    "sqlcipher_presets" => Ok(serde_json::to_value(service.sqlcipher_presets()).unwrap_or(serde_json::Value::Null)),
                    "quit" | "exit" => {
                        let _ = writeln!(stdout, "{{\"ok\":true,\"bye\":true}}");
                        let _ = stdout.flush();
                        break;
                    }
                    other => Err(ServiceError::InvalidArgument(format!("unknown session cmd: {other}"))),
                };
                match result {
                    Ok(val) => serde_json::json!({ "id": id, "ok": true, "result": val }),
                    Err(err) => serde_json::json!({ "id": id, "ok": false, "error": err.to_string() }),
                }
            }
        };
        if let Ok(text) = serde_json::to_string(&response) {
            let _ = writeln!(stdout, "{text}");
            let _ = stdout.flush();
        }
    }

    for sid in opened {
        let _ = service.close(&sid);
    }
    ExitCode::SUCCESS
}

fn offset_label(offset_secs: i32) -> String {
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    format!("{sign}{}:{:02}", abs / 3600, (abs % 3600) / 60)
}

fn apply_view(
    service: &CoreService,
    info: &SourceInfo,
    view: Option<ViewArg>,
) -> Result<(), ServiceError> {
    if let Some(view) = view {
        let target = view.into_view_mode();
        if info.view_mode != target {
            service.set_view_mode(&info.id, target)?;
        }
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn print_output(output: &Output, json: bool) -> Result<(), ServiceError> {
    if json {
        let text = match output {
            Output::Info(value) => serde_json::to_string_pretty(value)?,
            Output::Datasets(value) => serde_json::to_string_pretty(value)?,
            Output::Schema(value) => serde_json::to_string_pretty(value)?,
            Output::Rows(value) => serde_json::to_string_pretty(value)?,
            Output::Filter(value) => serde_json::to_string_pretty(value)?,
            Output::Tree(value) => serde_json::to_string_pretty(value)?,
            Output::Hex {
                source_id,
                offset,
                len,
                size,
                hex,
            } => serde_json::to_string_pretty(&serde_json::json!({
                "source_id": source_id,
                "target": "main",
                "offset": offset,
                "len": len,
                "size": size,
                "hex": hex,
            }))?,
            Output::Search { search_id, page } => {
                serde_json::to_string_pretty(&serde_json::json!({
                    "search_id": search_id,
                    "rows": page.rows,
                    "next_cursor": page.next_cursor,
                    "has_more": page.has_more,
                    "total_estimate": page.total_estimate,
                    "type_mismatch_count": page.type_mismatch_count,
                }))?
            }
            Output::Export(result) => serde_json::to_string_pretty(result)?,
            Output::Json(value) => serde_json::to_string_pretty(value)?,
        };
        println!("{text}");
        return Ok(());
    }

    match output {
        Output::Info(info) => {
            println!("id: {}", info.id);
            println!("path: {}", info.path);
            println!("name: {}", info.name);
            println!("format: {}", info.format);
            println!("size_bytes: {}", info.size_bytes);
            println!("view_mode: {:?}", info.view_mode);
            println!("read_only: {}", info.read_only);
            println!("sha256: {}", info.sha256.as_deref().unwrap_or("<pending>"));
            if let Some(dir) = &info.working_copy_dir {
                println!("working_copy_dir: {dir}");
            }
        }
        Output::Datasets(datasets) => {
            for dataset in datasets {
                match dataset.row_count_estimate {
                    Some(estimate) => {
                        println!("{}\t{:?}\trows~{}", dataset.id, dataset.kind, estimate)
                    }
                    None => println!("{}\t{:?}", dataset.id, dataset.kind),
                }
            }
        }
        Output::Schema(schema) => {
            for field in &schema.fields {
                println!(
                    "{}\t{}\t{}",
                    field.name, field.declared_type, field.storage_affinity
                );
            }
        }
        Output::Rows(page) => {
            for row in &page.rows {
                println!("{:?}\t{:?}", row.rowid, row.values);
            }
            if let Some(cursor) = &page.next_cursor {
                println!("next_cursor: {cursor}");
            }
            if page.type_mismatch_count > 0 {
                println!("type_mismatch_count: {}", page.type_mismatch_count);
            }
        }
        Output::Filter(validation) => {
            println!("valid: {}", validation.valid);
            println!("pushdown_supported: {}", validation.pushdown_supported);
            for diagnostic in &validation.diagnostics {
                println!(
                    "diagnostic: {} (span {}..{})",
                    diagnostic.message, diagnostic.span_start, diagnostic.span_end
                );
            }
        }
        Output::Tree(tree) => print_tree(tree, 0),
        Output::Hex {
            source_id,
            offset,
            len,
            size,
            hex,
        } => {
            println!("source: {source_id}");
            println!("offset: {offset} len: {len} size: {size}");
            for (index, chunk) in hex.as_bytes().chunks(32).enumerate() {
                let line_offset = offset + (index as u64) * 16;
                println!("{line_offset:08x}: {}", String::from_utf8_lossy(chunk));
            }
        }
        Output::Search { search_id, page } => {
            println!("search_id: {search_id}");
            println!(
                "hits: {} total_estimate: {:?} has_more: {}",
                page.rows.len(),
                page.total_estimate,
                page.has_more
            );
            for hit in &page.rows {
                println!("{hit:?}");
            }
        }
        Output::Export(result) => {
            println!("path: {}", result.path);
            println!("format: {:?}", result.format);
            println!("row_count: {}", result.row_count);
            println!("bytes_written: {}", result.bytes_written);
            if let Some(meta_path) = &result.meta_path {
                println!("meta_path: {meta_path}");
            }
        }
        Output::Json(value) => {
            println!("{}", serde_json::to_string_pretty(value)?);
        }
    }
    Ok(())
}

fn print_tree(node: &TreeNode, depth: usize) {
    let key = if node.key.is_empty() { "/" } else { &node.key };
    println!(
        "{}{}: {} ({})",
        "  ".repeat(depth),
        key,
        node.display_value,
        node.value_type
    );
    for child in &node.children {
        print_tree(child, depth + 1);
    }
}

fn report_error(json: bool, error: &ServiceError) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(error) {
            Ok(text) => eprintln!("{text}"),
            Err(_) => eprintln!("{{\"kind\":\"Internal\",\"message\":\"{error}\"}}"),
        }
    } else {
        eprintln!("error: {error}");
    }
    ExitCode::from(1)
}
