//! Minimal M1 debug CLI (`fdbv`) for ForensicDB Viewer.
//!
//! Every command opens an evidence source through the core service, runs one
//! read-only operation, and always closes the source before exit so the
//! original evidence is verified.

use std::fmt::Write as _;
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
}

fn command_path(command: &Command) -> &str {
    match command {
        Command::Info { path }
        | Command::Datasets { path, .. }
        | Command::Schema { path, .. }
        | Command::Rows { path, .. }
        | Command::ValidateFilter { path, .. }
        | Command::Tree { path }
        | Command::Hex { path, .. }
        | Command::Search { path, .. }
        | Command::Export { path, .. } => path,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let service = match CoreService::new(cli.work_dir.clone()) {
        Ok(service) => service,
        Err(error) => return report_error(cli.json, &error),
    };

    let path = command_path(&cli.command);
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
    }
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
