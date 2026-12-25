//! Minimal M1 debug CLI (`futileviewer-cli`) for futileviewer.
//!
//! Every command opens an evidence source through the core service, runs one
//! read-only operation, and always closes the source before exit so the
//! original evidence is verified.

mod mcp;

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use futileviewer_core::CoreService;
use futileviewer_service::{
    BlobExportMode, BlobRefId, ByteSearchHit, ByteSearchMode, DatasetId, DatasetSchema,
    DatasetSummary, ExportFormat, ExportOptions, ExportResult, FilterValidation, LogSearchMatch,
    OpenMode, PageResult, QueryRequest, RawTarget, RowData, SearchId, Service, ServiceError,
    SortDir, SortSpec, SourceId, SourceInfo, SqlCipherParams, TreeNode, ViewMode,
};
use serde_json::Value;

const DEFAULT_TZ_OFFSET_SECS: i32 = 28_800;
const MAX_TZ_OFFSET_SECS: i32 = 86_400;
const DEFAULT_EXTRACT_SCAN_BYTES: u32 = 4 * 1024 * 1024;
const READ_LOG_AUTO_LINE_NO_MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(name = "futileviewer-cli", version, about = "futileviewer debug CLI")]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    /// Base directory for working copies, blobs and the session log.
    #[arg(long, global = true)]
    work_dir: Option<PathBuf>,
    /// Explicit working-copy directory override for WorkingCopy mode.
    #[arg(long, global = true)]
    copy_dir: Option<PathBuf>,
    /// Open the original file directly with immutable=1 (no working copy).
    #[arg(long, global = true)]
    zero_copy: bool,
    /// Disable automatic linking of SQLite companion files (-wal/-shm/-journal).
    #[arg(long, global = true)]
    no_auto_link_companions: bool,
    /// Skip full original-file SHA-256 re-verification when closing sources on exit (N-39).
    #[arg(long, alias = "no-verify-on-close", global = true)]
    fast_close: bool,
    /// SQLCipher key/passphrase; when present the source is opened via open_sqlcipher.
    ///
    /// SECURITY: passing a key on the command line exposes it in shell history and
    /// process listings. Prefer --sqlcipher-key-file or the FUTILEVIEWER_SQLCIPHER_KEY
    /// environment variable.
    #[arg(long, global = true)]
    sqlcipher_key: Option<String>,
    /// Read the SQLCipher key/passphrase from a file (whitespace-trimmed).
    /// The FUTILEVIEWER_SQLCIPHER_KEY environment variable is also honored when no
    /// explicit key or key file is provided.
    #[arg(long, global = true, value_name = "PATH")]
    sqlcipher_key_file: Option<PathBuf>,
    /// Built-in SQLCipher parameter preset id.
    #[arg(long, global = true)]
    sqlcipher_preset: Option<String>,
    /// Override SQLCipher KDF iteration count.
    #[arg(long, global = true)]
    sqlcipher_kdf_iter: Option<u32>,
    /// Override SQLCipher page size.
    #[arg(long, global = true)]
    sqlcipher_page_size: Option<u32>,
    /// Override SQLCipher HMAC algorithm (HMAC_SHA1/HMAC_SHA256/HMAC_SHA512).
    #[arg(long, global = true)]
    sqlcipher_hmac_algo: Option<String>,
    /// Override SQLCipher KDF algorithm (PBKDF2_HMAC_SHA1/SHA256/SHA512).
    #[arg(long, global = true)]
    sqlcipher_kdf_algo: Option<String>,
    /// Override SQLCipher plaintext header size (currently only 0 is accepted by the service contract).
    #[arg(long, global = true)]
    sqlcipher_plaintext_header_size: Option<u32>,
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
        /// Sort specification FIELD[:asc|desc], repeatable.
        #[arg(long, value_name = "FIELD[:asc|desc]")]
        sort: Vec<String>,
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
        /// Sort specification FIELD[:asc|desc], repeatable.
        #[arg(long, value_name = "FIELD[:asc|desc]")]
        sort: Vec<String>,
        #[arg(long, default_value_t = 28_800)]
        tz_offset: i32,
        /// Skip waiting for background SHA-256 verification before exporting.
        #[arg(long)]
        no_wait_hash: bool,
        /// Optional maximum seconds to wait for SHA-256 verification.
        #[arg(long)]
        hash_timeout: Option<u64>,
        /// Emit SHA-256 verification wait progress to stderr.
        #[arg(long)]
        progress: bool,
        /// Overwrite an existing export target (including CSV `.meta.json`).
        /// Original evidence, companion files, working copies, and `sessions.jsonl`
        /// are always protected by the Service layer and cannot be overwritten.
        #[arg(long)]
        force: bool,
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
        /// Optional case-insensitive keyword filter for fragments/records.
        #[arg(long)]
        query: Option<String>,
        /// Include structured recovered-record summary details.
        #[arg(long)]
        records: bool,
    },
    /// Run recursive BLOB/Protobuf/compression decode chain on a file.
    DecodeBlob {
        path: String,
        #[arg(long, default_value_t = 4)]
        max_depth: u32,
        /// Optional compiled protobuf `FileDescriptorSet` (`.binpb`) path.
        #[arg(long)]
        descriptor: Option<PathBuf>,
        /// Fully-qualified protobuf message name inside `--descriptor`.
        #[arg(long)]
        message: Option<String>,
    },
    /// Stream-search a text/log file for matching lines.
    SearchLog {
        path: String,
        #[arg(long)]
        query: String,
        #[arg(long)]
        regex: bool,
        #[arg(long)]
        ignore_case: bool,
        /// Show or hide ANSI stripping (default strips ANSI unless --no-strip-ansi).
        #[arg(long, conflicts_with = "no_strip_ansi")]
        strip_ansi: bool,
        #[arg(long, conflicts_with = "strip_ansi")]
        no_strip_ansi: bool,
        #[arg(long, default_value_t = 200)]
        max_matches: u32,
    },
    /// Read a context window of log lines around a byte offset.
    ReadLogWindow {
        path: String,
        #[arg(long)]
        offset: u64,
        /// Known 1-based line number at `--offset`. When omitted, files up to
        /// 8 MiB are counted from the start; larger files use a relative hint of
        /// 1 and emit a notice to stderr.
        #[arg(long)]
        line_no: Option<u64>,
        #[arg(long, default_value_t = 10)]
        before: u32,
        #[arg(long, default_value_t = 10)]
        after: u32,
        /// Show or hide ANSI stripping (default strips ANSI unless --no-strip-ansi).
        #[arg(long, conflicts_with = "no_strip_ansi")]
        strip_ansi: bool,
        #[arg(long, conflicts_with = "strip_ansi")]
        no_strip_ansi: bool,
    },
    /// Extract printable string runs from raw source bytes.
    ExtractStrings {
        path: String,
        #[arg(long, value_enum, default_value_t = TargetArg::Main)]
        target: TargetArg,
        #[arg(long, default_value = "utf-8")]
        encoding: String,
        #[arg(long, default_value_t = 4)]
        min_len: u32,
        #[arg(long, default_value_t = 500)]
        max_results: u32,
        #[arg(long, default_value_t = 0)]
        start_offset: u64,
        #[arg(long, default_value_t = DEFAULT_EXTRACT_SCAN_BYTES)]
        max_scan_bytes: u32,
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
    /// Interactive / scriptable JSONL session mode (one JSON command per stdin line,
    /// max 32 MiB per line; invalid UTF-8 or I/O errors return a JSON error line and
    /// a non-zero exit code).
    Session,
    /// Run a local read-only stdio MCP (Model Context Protocol) server.
    /// open_source has no per-call SQLCipher parameters; global --sqlcipher-* options
    /// and FUTILEVIEWER_SQLCIPHER_KEY configured at server startup are honored.
    Mcp {
        /// Handling policy when a JSON-RPC request line exceeds 32 MiB.
        #[arg(long, value_enum, default_value_t = OverlongLineArg::Disconnect)]
        on_overlong_line: OverlongLineArg,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OverlongLineArg {
    /// Fail-closed: emit `-32600` error and terminate the MCP stream.
    Disconnect,
    /// Emit `-32600` error, discard remainder of the oversized line, and continue.
    Skip,
}

impl OverlongLineArg {
    fn into_policy(self) -> mcp::OverlongLinePolicy {
        match self {
            Self::Disconnect => mcp::OverlongLinePolicy::Disconnect,
            Self::Skip => mcp::OverlongLinePolicy::Skip,
        }
    }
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

#[derive(Clone, Debug, Default)]
struct SqlCipherCliOptions {
    key: Option<String>,
    key_is_raw_hex: Option<bool>,
    preset: Option<String>,
    cipher_compatibility: Option<u8>,
    kdf_iter: Option<u32>,
    page_size: Option<u32>,
    hmac_algo: Option<String>,
    kdf_algo: Option<String>,
    plaintext_header_size: Option<u32>,
}

impl SqlCipherCliOptions {
    fn has_non_key_options(&self) -> bool {
        self.key_is_raw_hex.is_some()
            || self.preset.is_some()
            || self.cipher_compatibility.is_some()
            || self.kdf_iter.is_some()
            || self.page_size.is_some()
            || self.hmac_algo.is_some()
            || self.kdf_algo.is_some()
            || self.plaintext_header_size.is_some()
    }
}

#[derive(Clone, Debug)]
struct OpenCliOptions {
    zero_copy: bool,
    copy_dir: Option<String>,
    auto_link_companions: bool,
    sqlcipher: SqlCipherCliOptions,
}

impl OpenCliOptions {
    fn mode(&self) -> OpenMode {
        build_open_mode(self.zero_copy, self.copy_dir.clone())
    }
}

fn build_open_mode(zero_copy: bool, copy_dir: Option<String>) -> OpenMode {
    if zero_copy {
        OpenMode::ZeroCopyImmutable
    } else {
        OpenMode::WorkingCopy { copy_dir }
    }
}

fn resolve_sqlcipher_key(cli: &Cli) -> Result<Option<String>, ServiceError> {
    if let Some(key) = cli.sqlcipher_key.as_deref() {
        if !key.is_empty() {
            return Ok(Some(key.to_string()));
        }
    }
    if let Some(path) = cli.sqlcipher_key_file.as_ref() {
        let metadata = std::fs::metadata(path).map_err(|error| {
            ServiceError::Io(format!(
                "failed to read SQLCipher key file {}: {error}",
                path.display()
            ))
        })?;
        if metadata.len() > 64 * 1024 {
            return Err(ServiceError::InvalidArgument(
                "SQLCipher key file exceeds 64 KiB limit".to_string(),
            ));
        }
        let content = std::fs::read_to_string(path).map_err(|error| {
            ServiceError::Io(format!(
                "failed to read SQLCipher key file {}: {error}",
                path.display()
            ))
        })?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(ServiceError::InvalidArgument(
                "SQLCipher key file is empty".to_string(),
            ));
        }
        return Ok(Some(trimmed.to_string()));
    }
    if let Ok(value) = std::env::var("FUTILEVIEWER_SQLCIPHER_KEY") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_string()));
        }
    }
    Ok(None)
}

fn open_options_from_cli(cli: &Cli) -> Result<OpenCliOptions, ServiceError> {
    let copy_dir = cli
        .copy_dir
        .as_ref()
        .or(cli.work_dir.as_ref())
        .map(|dir| dir.to_string_lossy().into_owned());
    let key = resolve_sqlcipher_key(cli)?;
    Ok(OpenCliOptions {
        zero_copy: cli.zero_copy,
        copy_dir,
        auto_link_companions: !cli.no_auto_link_companions,
        sqlcipher: SqlCipherCliOptions {
            key,
            key_is_raw_hex: None,
            preset: cli.sqlcipher_preset.clone(),
            cipher_compatibility: None,
            kdf_iter: cli.sqlcipher_kdf_iter,
            page_size: cli.sqlcipher_page_size,
            hmac_algo: cli.sqlcipher_hmac_algo.clone(),
            kdf_algo: cli.sqlcipher_kdf_algo.clone(),
            plaintext_header_size: cli.sqlcipher_plaintext_header_size,
        },
    })
}

fn build_sqlcipher_params(
    service: &CoreService,
    options: &SqlCipherCliOptions,
) -> Result<SqlCipherParams, ServiceError> {
    let key = options
        .key
        .clone()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ServiceError::InvalidArgument("SQLCipher key must not be empty".to_string())
        })?;

    let mut key_is_raw_hex = false;
    let mut cipher_compatibility: Option<u8> = None;
    let mut cipher_page_size = None;
    let mut kdf_iter = None;
    let mut hmac_algorithm = None;
    let mut kdf_algorithm = None;

    if let Some(name) = options.preset.as_deref() {
        let presets = service.sqlcipher_presets();
        let preset = presets
            .into_iter()
            .find(|preset| preset.id.eq_ignore_ascii_case(name.trim()))
            .ok_or_else(|| {
                ServiceError::InvalidArgument(format!("unknown SQLCipher preset '{name}'"))
            })?;
        key_is_raw_hex = preset.raw_hex_key;
        cipher_compatibility = match preset.cipher_compatibility {
            Some(value) => Some(u8::try_from(value).map_err(|_| {
                ServiceError::InvalidArgument(format!(
                    "SQLCipher preset '{name}' cipher_compatibility is out of range"
                ))
            })?),
            None => None,
        };
        cipher_page_size = preset.cipher_page_size;
        kdf_iter = preset.kdf_iter;
    }

    if let Some(value) = options.key_is_raw_hex {
        key_is_raw_hex = value;
    }
    if let Some(value) = options.cipher_compatibility {
        cipher_compatibility = Some(value);
    }
    if let Some(value) = options.page_size {
        cipher_page_size = Some(value);
    }
    if let Some(value) = options.kdf_iter {
        kdf_iter = Some(value);
    }
    if let Some(value) = options.hmac_algo.clone() {
        hmac_algorithm = Some(value);
    }
    if let Some(value) = options.kdf_algo.clone() {
        kdf_algorithm = Some(value);
    }
    if let Some(size) = options.plaintext_header_size {
        if size != 0 {
            return Err(ServiceError::InvalidArgument(
                "--sqlcipher-plaintext-header-size is not supported by the current service contract"
                    .to_string(),
            ));
        }
    }

    Ok(SqlCipherParams {
        key,
        key_is_raw_hex,
        cipher_compatibility,
        cipher_page_size,
        kdf_iter,
        hmac_algorithm,
        kdf_algorithm,
    })
}

fn open_source(
    service: &CoreService,
    path: &str,
    options: &OpenCliOptions,
) -> Result<SourceInfo, ServiceError> {
    if options.sqlcipher.key.is_some() {
        let params = build_sqlcipher_params(service, &options.sqlcipher)?;
        service.open_sqlcipher(path, options.mode(), params)
    } else {
        if options.sqlcipher.has_non_key_options() {
            return Err(ServiceError::InvalidArgument(
                "--sqlcipher-key is required when other SQLCipher options are specified"
                    .to_string(),
            ));
        }
        service.open_with_options(path, options.mode(), options.auto_link_companions)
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
        | Command::SearchLog { path, .. }
        | Command::ReadLogWindow { path, .. }
        | Command::ExtractStrings { path, .. }
        | Command::Profiles { path } => Some(path.as_str()),
        Command::MmkvDecrypt { .. }
        | Command::SqlcipherPresets
        | Command::PluginList { .. }
        | Command::PluginCall { .. }
        | Command::VerifyAudit
        | Command::Session
        | Command::Mcp { .. } => None,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let service = match CoreService::new(cli.work_dir.clone()) {
        Ok(service) => service,
        Err(error) => return report_error(cli.json, &error),
    };
    let open_options = match open_options_from_cli(&cli) {
        Ok(options) => options,
        Err(error) => return report_error(cli.json, &error),
    };

    if matches!(cli.command, Command::Session) {
        return run_jsonl_session(&service, &open_options, cli.fast_close);
    }
    if let Command::Mcp { on_overlong_line } = cli.command {
        return mcp::run_mcp_server(
            &service,
            &open_options,
            cli.fast_close,
            on_overlong_line.into_policy(),
        );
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
    let info = match open_source(&service, path, &open_options) {
        Ok(info) => info,
        Err(error) => return report_error(cli.json, &error),
    };

    let operation = run_command(&service, &info, &cli.command, cli.json);
    // N-36 / N-39: Skip full original-file SHA-256 wait+rehash on exit when:
    // - the operation failed (fast-fail / timeout semantics), or
    // - `--fast-close` / `--no-verify-on-close` was explicitly requested.
    let close_result = if operation.is_err() || cli.fast_close {
        service.close_fast_on_exit(&info.id)
    } else {
        let show_close_notice =
            !cli.json || matches!(cli.command, Command::Export { progress: true, .. });
        if show_close_notice {
            eprintln!("[futileviewer-cli] Verifying original evidence SHA-256 on close…");
        }
        service.close(&info.id)
    };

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

fn is_hash_not_ready_error(err: &ServiceError) -> bool {
    let msg = err.to_string();
    msg.to_ascii_lowercase().contains("hash") || msg.contains("哈希校验尚未完成")
}

/// N-43: Append guidance hint without duplicating the `invalid argument:` Display prefix.
fn append_invalid_arg_hint(err: ServiceError, hint: &str) -> ServiceError {
    match err {
        ServiceError::InvalidArgument(msg) => {
            ServiceError::InvalidArgument(format!("{msg}; {hint}"))
        }
        other => ServiceError::InvalidArgument(format!("{other}; {hint}")),
    }
}

fn wait_hash_with_options(
    service: &CoreService,
    source_id: &SourceId,
    timeout_secs: Option<u64>,
    show_progress: bool,
    json_mode: bool,
) -> Result<futileviewer_service::HashState, ServiceError> {
    let start = std::time::Instant::now();
    let deadline = timeout_secs.map(|s| start + std::time::Duration::from_secs(s));
    let mut emitted_notice = false;
    let mut last_pct: Option<u32> = None;

    loop {
        let state = service.hash_status(source_id)?;
        match state {
            futileviewer_service::HashState::Ready { .. } => {
                if emitted_notice {
                    eprintln!(
                        "[futileviewer-cli] SHA-256 verification ready ({:.2}s)",
                        start.elapsed().as_secs_f64()
                    );
                }
                return Ok(state);
            }
            futileviewer_service::HashState::Failed { ref error } => {
                return Err(ServiceError::Internal(format!(
                    "SHA-256 verification failed: {error}"
                )));
            }
            futileviewer_service::HashState::Pending
            | futileviewer_service::HashState::Computing { .. } => {
                let elapsed = start.elapsed();
                if let Some(dl) = deadline {
                    if std::time::Instant::now() >= dl {
                        return Err(ServiceError::Internal(format!(
                            "timed out waiting for SHA-256 verification after {:.1}s (increase --hash-timeout or check source I/O)",
                            elapsed.as_secs_f64()
                        )));
                    }
                }
                let should_emit = show_progress
                    || (!json_mode && elapsed >= std::time::Duration::from_millis(300));
                if should_emit {
                    let pct = match state {
                        futileviewer_service::HashState::Computing { progress } => {
                            ((progress * 100.0).round() as u32).min(100)
                        }
                        _ => 0,
                    };
                    if !emitted_notice || last_pct != Some(pct) {
                        eprintln!(
                            "[futileviewer-cli] Waiting for SHA-256 verification: {pct}% ({:.1}s)",
                            elapsed.as_secs_f64()
                        );
                        emitted_notice = true;
                        last_pct = Some(pct);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

fn run_command(
    service: &CoreService,
    info: &SourceInfo,
    command: &Command,
    json_mode: bool,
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
            sort,
            tz_offset,
            ..
        } => {
            apply_view(service, info, *view)?;
            let sort = parse_sort_specs(sort)?;
            let tz_offset = validate_tz_offset_secs(*tz_offset, "tz_offset")?;
            let query_id = service.query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new(dataset.clone()),
                filter: filter.clone(),
                sort,
                page_size: Some(*limit),
                tz_offset_secs: Some(tz_offset),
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
                        Some(raw) => parse_cli_encodings(raw)?,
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
                    if *ignore_case {
                        pattern = apply_regex_ignore_case(&pattern);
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
            sort,
            tz_offset,
            no_wait_hash,
            hash_timeout,
            progress,
            force,
            ..
        } => {
            // GLM-20: refuse to clobber an existing output target unless the
            // caller explicitly passes `--force`. Protected evidence paths are
            // still unconditionally rejected by `core-app` even with `--force`.
            check_export_overwrite_gate(out, *format, *force)?;
            // GLM-21: warn when writing a new export into the same directory as
            // the opened original evidence (continues without blocking).
            warn_if_export_in_evidence_dir(out, &info.path);
            // N-20 / N-30: wait for background SHA-256 readiness gate with optional
            // timeout and stderr progress output (never polluting stdout JSON).
            if !*no_wait_hash {
                wait_hash_with_options(service, &info.id, *hash_timeout, *progress, json_mode)?;
            }
            let filter_text = filter.as_ref().map(|parts| parts.join(" "));
            let sort = parse_sort_specs(sort)?;
            let tz_offset = validate_tz_offset_secs(*tz_offset, "tz_offset")?;
            let query_id = service.query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new(dataset.clone()),
                filter: filter_text,
                sort,
                page_size: None,
                tz_offset_secs: Some(tz_offset),
            })?;
            let options = ExportOptions {
                output_path: Some(out.to_string_lossy().into_owned()),
                include_metadata_header: false,
                include_decoded_timestamps: true,
                timezone: format!("UTC{}", offset_label(tz_offset)),
                blob_mode: blob_mode.into_blob_mode(),
                limit: None,
            };
            let result = service
                .export(&query_id, format.into_format(), options)
                .map_err(|err| {
                    if *no_wait_hash && is_hash_not_ready_error(&err) {
                        append_invalid_arg_hint(
                            err,
                            "re-run without --no-wait-hash so CLI waits for SHA-256 verification",
                        )
                    } else {
                        err
                    }
                })?;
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
            query,
            records,
            ..
        } => {
            let report = service.recover_deleted_report_filtered(
                &info.id,
                *max_pages,
                *max_results,
                query.as_deref(),
            )?;
            let truncated =
                report.truncated_pages || report.truncated_results || report.wal_truncated;
            let record_count = report.records.len();
            let records_truncated = report.records_truncated;
            let mut val = serde_json::to_value(&report)?;
            if let Some(obj) = val.as_object_mut() {
                // Backward-compatibility fields for pre-v0.3.2 CLI JSON consumers.
                obj.insert("source_id".to_string(), serde_json::json!(info.id));
                obj.insert("max_pages_budget".to_string(), serde_json::json!(max_pages));
                obj.insert("truncated".to_string(), serde_json::json!(truncated));
                obj.insert("records_count".to_string(), serde_json::json!(record_count));
                if *records {
                    obj.insert(
                        "records_summary".to_string(),
                        serde_json::json!({
                            "record_count": record_count,
                            "records_truncated": records_truncated,
                        }),
                    );
                }
            }
            Ok(Output::Json(val))
        }
        Command::DecodeBlob {
            max_depth,
            descriptor,
            message,
            ..
        } => {
            let target = RawTarget::SourceMain(info.id.clone());
            let nodes = match (descriptor, message) {
                (Some(desc_path), Some(msg_name)) => {
                    service.decode_blob_with_descriptor(&target, desc_path, msg_name)?
                }
                (Some(_), None) => {
                    return Err(ServiceError::InvalidArgument(
                        "--message is required when --descriptor is provided".to_string(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(ServiceError::InvalidArgument(
                        "--descriptor is required when --message is provided".to_string(),
                    ));
                }
                (None, None) => service.decode_blob(&target, *max_depth)?,
            };
            Ok(Output::Json(serde_json::to_value(nodes)?))
        }
        Command::SearchLog {
            query,
            regex,
            ignore_case,
            strip_ansi,
            no_strip_ansi,
            max_matches,
            ..
        } => {
            let strip_ansi = *strip_ansi || !*no_strip_ansi;
            let result = service.search_log(
                &info.id,
                query,
                *regex,
                *ignore_case,
                strip_ansi,
                *max_matches,
            )?;
            Ok(Output::Json(serde_json::to_value(result)?))
        }
        Command::ReadLogWindow {
            offset,
            line_no,
            before,
            after,
            strip_ansi,
            no_strip_ansi,
            ..
        } => {
            let strip_ansi = *strip_ansi || !*no_strip_ansi;
            let resolved_line_no =
                resolve_read_log_line_no(service, &info.id, *offset, *line_no, true)?;
            let lines = read_log_window_with_context(
                service,
                &info.id,
                *offset,
                resolved_line_no,
                *before,
                *after,
                strip_ansi,
            )?;
            Ok(Output::Json(serde_json::to_value(lines)?))
        }
        Command::ExtractStrings {
            target,
            encoding,
            min_len,
            max_results,
            start_offset,
            max_scan_bytes,
            ..
        } => {
            let raw_target = match target {
                TargetArg::Main => RawTarget::SourceMain(info.id.clone()),
                TargetArg::Wal => RawTarget::SourceWal(info.id.clone()),
            };
            let strings = service.extract_strings(
                &raw_target,
                encoding,
                *min_len,
                *max_results,
                *start_offset,
                *max_scan_bytes,
            )?;
            Ok(Output::Json(serde_json::to_value(strings)?))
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
        | Command::Session
        | Command::Mcp { .. } => unreachable!("handled before source open"),
    }
}

fn run_standalone_command(
    service: &CoreService,
    command: &Command,
) -> Result<Output, ServiceError> {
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
            let list = service.inspect_plugins(plugins_dir);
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

fn parse_sort_spec(raw: &str) -> Result<SortSpec, ServiceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ServiceError::InvalidArgument(
            "sort spec must not be empty".to_string(),
        ));
    }
    let (field, direction) = match trimmed.split_once(':') {
        Some((field, direction)) => (field.trim(), Some(direction.trim())),
        None => (trimmed, None),
    };
    if field.is_empty() {
        return Err(ServiceError::InvalidArgument(format!(
            "sort spec '{raw}' has an empty field name"
        )));
    }
    let dir = match direction {
        None => SortDir::Asc,
        Some(direction) => parse_sort_dir(direction).map_err(|_| {
            ServiceError::InvalidArgument(format!(
                "invalid sort direction '{direction}' in sort spec '{raw}' (expected asc or desc)"
            ))
        })?,
    };
    Ok(SortSpec {
        field: field.to_string(),
        dir,
    })
}

fn parse_sort_dir(raw: &str) -> Result<SortDir, ServiceError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("asc") {
        Ok(SortDir::Asc)
    } else if trimmed.eq_ignore_ascii_case("desc") {
        Ok(SortDir::Desc)
    } else {
        Err(ServiceError::InvalidArgument(format!(
            "invalid sort direction '{trimmed}' (expected asc or desc)"
        )))
    }
}

fn parse_sort_specs(values: &[String]) -> Result<Vec<SortSpec>, ServiceError> {
    values.iter().map(|value| parse_sort_spec(value)).collect()
}

fn parse_cli_encodings(raw: &str) -> Result<Vec<String>, ServiceError> {
    let list = raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if list.is_empty() {
        Err(ServiceError::InvalidArgument(
            "--encodings must not be empty".to_string(),
        ))
    } else {
        Ok(list)
    }
}

fn validate_tz_offset_secs(value: i32, field: &str) -> Result<i32, ServiceError> {
    if !(-MAX_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&value) {
        Err(ServiceError::InvalidArgument(format!(
            "{field} must be within [-{MAX_TZ_OFFSET_SECS}, {MAX_TZ_OFFSET_SECS}] seconds, got {value}"
        )))
    } else {
        Ok(value)
    }
}

fn read_log_window_with_context(
    service: &CoreService,
    source_id: &SourceId,
    offset: u64,
    line_no_hint: u64,
    before: u32,
    after: u32,
    strip_ansi: bool,
) -> Result<Vec<LogSearchMatch>, ServiceError> {
    service.read_log_context(source_id, offset, line_no_hint, before, after, strip_ansi)
}

/// Resolve the 1-based line number hint for `read-log-window`.
///
/// Explicit `--line-no` values are used directly without rescanning. When
/// omitted, files up to [`READ_LOG_AUTO_LINE_NO_MAX_BYTES`] are counted from
/// the start via the read-only service; larger files fall back to hint `1`
/// with an explicit stderr notice so line numbers are never silently wrong.
fn resolve_read_log_line_no(
    service: &CoreService,
    source_id: &SourceId,
    offset: u64,
    explicit_line_no: Option<u64>,
    warn_on_large: bool,
) -> Result<u64, ServiceError> {
    if let Some(line_no) = explicit_line_no {
        return Ok(line_no);
    }
    let target = RawTarget::SourceMain(source_id.clone());
    let size = service.raw_size(&target)?;
    if size <= READ_LOG_AUTO_LINE_NO_MAX_BYTES {
        let read_len = usize::try_from(offset.min(size)).unwrap_or(usize::MAX);
        let bytes = service.raw_read(&target, 0, read_len)?;
        let newline_count = bytes.iter().filter(|&&byte| byte == b'\n').count() as u64;
        return Ok(newline_count.saturating_add(1));
    }
    if warn_on_large {
        eprintln!(
            "提示：未指定 --line-no 且文件大于 8 MiB，已跳过全文行号扫描；返回的 line_no 以 1 为相对起点（可使用 --line-no 提供已知行号）。"
        );
    }
    Ok(1)
}

enum SessionLineOutcome {
    Response(serde_json::Value),
    Quit(serde_json::Value),
}

fn run_jsonl_session(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
) -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    match run_jsonl_session_stream(service, open_options, fast_close, stdin.lock(), &mut writer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}

fn run_jsonl_session_stream<R: BufRead, W: Write>(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
    reader: R,
    writer: &mut W,
) -> io::Result<()> {
    run_jsonl_session_stream_with_limit(
        service,
        open_options,
        fast_close,
        mcp::MAX_MCP_LINE_BYTES,
        reader,
        writer,
    )
}

fn run_jsonl_session_stream_with_limit<R: BufRead, W: Write>(
    service: &CoreService,
    open_options: &OpenCliOptions,
    fast_close: bool,
    max_line_bytes: usize,
    mut reader: R,
    writer: &mut W,
) -> io::Result<()> {
    let mut opened: Vec<SourceId> = Vec::new();
    let mut stream_error: Option<io::Error> = None;
    loop {
        let line = match mcp::read_line_bounded_with_limits(
            &mut reader,
            max_line_bytes,
            false,
            mcp::MAX_OVERLONG_DRAIN_BYTES,
            "session JSONL",
        ) {
            Ok(Some(Ok(line))) => line,
            Ok(None) => break,
            Ok(Some(Err(message))) => {
                let err_line = serde_json::json!({
                    "id": Value::Null,
                    "ok": false,
                    "error": message.clone(),
                });
                if let Ok(text) = serde_json::to_string(&err_line) {
                    let _ = writeln!(writer, "{text}");
                    let _ = writer.flush();
                }
                stream_error = Some(io::Error::new(io::ErrorKind::InvalidData, message));
                break;
            }
            Err(err) => {
                let detail = err.to_string();
                let err_line = serde_json::json!({
                    "id": Value::Null,
                    "ok": false,
                    "error": format!("session input read error: {detail}"),
                });
                if let Ok(text) = serde_json::to_string(&err_line) {
                    let _ = writeln!(writer, "{text}");
                    let _ = writer.flush();
                }
                stream_error = Some(err);
                break;
            }
        };
        match process_session_line(service, open_options, fast_close, &mut opened, &line) {
            None => continue,
            Some(SessionLineOutcome::Quit(value)) => {
                if let Ok(text) = serde_json::to_string(&value) {
                    let _ = writeln!(writer, "{text}");
                }
                let _ = writer.flush();
                break;
            }
            Some(SessionLineOutcome::Response(response)) => {
                if let Ok(text) = serde_json::to_string(&response) {
                    let _ = writeln!(writer, "{text}");
                    let _ = writer.flush();
                }
            }
        }
    }
    if !opened.is_empty() && !fast_close {
        eprintln!("[futileviewer-cli] Verifying original evidence SHA-256 on close…");
    }
    for sid in opened {
        if fast_close {
            let _ = service.close_fast_on_exit(&sid);
        } else {
            let _ = service.close(&sid);
        }
    }
    match stream_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn process_session_line(
    service: &CoreService,
    open_options: &OpenCliOptions,
    default_fast_close: bool,
    opened: &mut Vec<SourceId>,
    line: &str,
) -> Option<SessionLineOutcome> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let response = match serde_json::from_str::<serde_json::Value>(trimmed) {
        Err(e) => serde_json::json!({ "ok": false, "error": format!("invalid json: {e}") }),
        Ok(req) => {
            let id = req.get("id").cloned();
            let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
            if matches!(cmd, "quit" | "exit") {
                return Some(SessionLineOutcome::Quit(
                    serde_json::json!({ "ok": true, "bye": true }),
                ));
            }
            let result: Result<serde_json::Value, ServiceError> = match cmd {
                "open" => session_open(service, open_options, &req, opened),
                "open_sqlcipher" => session_open_sqlcipher(service, open_options, &req, opened),
                "close" => {
                    let sid = session_source_id(&req);
                    let fast_opt = session_bool_strict(&req, &["fast", "fast_close"]);
                    let verify_opt = session_bool_strict(&req, &["verify_on_close"]);
                    match (fast_opt, verify_opt) {
                        (Err(e), _) | (_, Err(e)) => Err(e),
                        (Ok(fast_arg), Ok(verify_arg)) => {
                            let fast = match (fast_arg, verify_arg) {
                                (Some(f), _) => f,
                                (None, Some(verify)) => !verify,
                                (None, None) => default_fast_close,
                            };
                            let close_res = if fast {
                                service.close_fast_on_exit(&sid)
                            } else {
                                service.close(&sid)
                            };
                            if close_res.is_ok() {
                                opened.retain(|existing| existing != &sid);
                            }
                            close_res.map(|()| serde_json::json!({ "closed": true, "fast": fast }))
                        }
                    }
                }
                "datasets" => {
                    let sid = session_source_id(&req);
                    service
                        .list_datasets(&sid)
                        .and_then(|v| Ok(serde_json::to_value(v)?))
                }
                "schema" => session_schema(service, &req),
                "rows" => session_rows(service, &req),
                "validate_filter" => session_validate_filter(service, &req),
                "tree" => session_tree(service, &req),
                "hex" => session_hex(service, &req),
                "search" => session_search(service, &req),
                "export" => session_export(service, &req),
                "info" => session_info(service, &req),
                "wait_hash" => session_wait_hash(service, &req),
                "decode_blob" => session_decode_blob(service, &req),
                "sql" => {
                    let sid = session_source_id(&req);
                    let sql = match session_string_strict(&req, &["sql"]) {
                        Ok(val) => val.unwrap_or_default(),
                        Err(err) => {
                            return Some(SessionLineOutcome::Response(session_response(
                                id,
                                Err(err),
                            )))
                        }
                    };
                    let limit = match session_u32_or(&req, &["limit"], 500) {
                        Ok(value) => value,
                        Err(err) => {
                            return Some(SessionLineOutcome::Response(session_response(
                                id,
                                Err(err),
                            )))
                        }
                    };
                    service
                        .execute_sql(&sid, &sql, limit)
                        .and_then(|v| Ok(serde_json::to_value(v)?))
                }
                "locate_offset" => {
                    let sid = session_source_id(&req);
                    let offset = match session_u64_strict(&req, &["offset"]) {
                        Ok(val) => val.unwrap_or(0),
                        Err(err) => {
                            return Some(SessionLineOutcome::Response(session_response(
                                id,
                                Err(err),
                            )))
                        }
                    };
                    service
                        .locate_offset(&sid, offset)
                        .and_then(|v| Ok(serde_json::to_value(v)?))
                }
                "locate_row" => {
                    let sid = session_source_id(&req);
                    let dataset = match session_string_strict(&req, &["dataset"]) {
                        Ok(val) => val.unwrap_or_default(),
                        Err(err) => {
                            return Some(SessionLineOutcome::Response(session_response(
                                id,
                                Err(err),
                            )))
                        }
                    };
                    let rowid = match session_i64_strict(&req, &["rowid"]) {
                        Ok(val) => val.unwrap_or(0),
                        Err(err) => {
                            return Some(SessionLineOutcome::Response(session_response(
                                id,
                                Err(err),
                            )))
                        }
                    };
                    service
                        .locate_row(&sid, &dataset, rowid)
                        .and_then(|v| Ok(serde_json::to_value(v)?))
                }
                "recover_deleted" => session_recover_deleted(service, &req),
                "search_log" => session_search_log(service, &req),
                "read_log_window" => session_read_log_window(service, &req),
                "extract_strings" => session_extract_strings(service, &req),
                "profiles" => {
                    let sid = session_source_id(&req);
                    service
                        .match_app_profiles(&sid)
                        .and_then(|v| Ok(serde_json::to_value(v)?))
                }
                "verify_audit" => service
                    .verify_session_chain()
                    .and_then(|v| Ok(serde_json::to_value(v)?)),
                "sqlcipher_presets" => {
                    Ok(serde_json::to_value(service.sqlcipher_presets()).unwrap_or(Value::Null))
                }
                other => Err(ServiceError::InvalidArgument(format!(
                    "unknown session cmd: {other}"
                ))),
            };
            session_response(id, result)
        }
    };
    Some(SessionLineOutcome::Response(response))
}

fn session_response(id: Option<Value>, result: Result<Value, ServiceError>) -> serde_json::Value {
    match result {
        Ok(val) => serde_json::json!({ "id": id, "ok": true, "result": val }),
        Err(err) => serde_json::json!({ "id": id, "ok": false, "error": err.to_string() }),
    }
}

fn session_source_id(req: &Value) -> SourceId {
    SourceId::new(
        session_lookup(req, &["source_id"])
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    )
}

fn value_lookup<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let object = value.as_object()?;
    for key in keys {
        if let Some(found) = object.get(*key) {
            if !found.is_null() {
                return Some(found);
            }
        }
    }
    None
}

fn session_lookup<'a>(req: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    if let Some(found) = value_lookup(req, keys) {
        return Some(found);
    }
    req.get("params")
        .and_then(|params| value_lookup(params, keys))
}

fn session_string(req: &Value, keys: &[&str]) -> Option<String> {
    session_lookup(req, keys)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn session_string_strict(req: &Value, keys: &[&str]) -> Result<Option<String>, ServiceError> {
    match session_lookup(req, keys) {
        None => Ok(None),
        Some(value) => value.as_str().map(|s| Some(s.to_string())).ok_or_else(|| {
            ServiceError::InvalidArgument(format!("field '{}' must be a string", keys[0]))
        }),
    }
}

fn session_bool_strict(req: &Value, keys: &[&str]) -> Result<Option<bool>, ServiceError> {
    match session_lookup(req, keys) {
        None => Ok(None),
        Some(value) => value.as_bool().map(Some).ok_or_else(|| {
            ServiceError::InvalidArgument(format!("field '{}' must be a boolean", keys[0]))
        }),
    }
}

fn session_u64_strict(req: &Value, keys: &[&str]) -> Result<Option<u64>, ServiceError> {
    match session_lookup(req, keys) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            ServiceError::InvalidArgument(format!(
                "field '{}' must be an unsigned integer",
                keys[0]
            ))
        }),
    }
}

fn session_i64_strict(req: &Value, keys: &[&str]) -> Result<Option<i64>, ServiceError> {
    match session_lookup(req, keys) {
        None => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or_else(|| {
            ServiceError::InvalidArgument(format!("field '{}' must be a signed integer", keys[0]))
        }),
    }
}

fn value_u64_strict(value: &Value, field: &str) -> Result<u64, ServiceError> {
    value.as_u64().ok_or_else(|| {
        ServiceError::InvalidArgument(format!("field '{field}' must be an unsigned integer"))
    })
}

fn value_bool_strict(value: &Value, field: &str) -> Result<bool, ServiceError> {
    value
        .as_bool()
        .ok_or_else(|| ServiceError::InvalidArgument(format!("field '{field}' must be a boolean")))
}

fn session_u32_opt(req: &Value, keys: &[&str]) -> Result<Option<u32>, ServiceError> {
    match session_lookup(req, keys) {
        None => Ok(None),
        Some(value) => {
            let number = value.as_u64().ok_or_else(|| {
                ServiceError::InvalidArgument(format!(
                    "field '{}' must be an unsigned integer",
                    keys[0]
                ))
            })?;
            u32::try_from(number).map(Some).map_err(|_| {
                ServiceError::InvalidArgument(format!("field '{}' is out of u32 range", keys[0]))
            })
        }
    }
}

fn session_u32_or(req: &Value, keys: &[&str], default: u32) -> Result<u32, ServiceError> {
    Ok(session_u32_opt(req, keys)?.unwrap_or(default))
}

fn session_tz_offset(req: &Value) -> Result<i32, ServiceError> {
    let value = match session_lookup(req, &["tz_offset", "tz_offset_secs"]) {
        None => return Ok(DEFAULT_TZ_OFFSET_SECS),
        Some(value) => {
            let number = value.as_i64().ok_or_else(|| {
                ServiceError::InvalidArgument(
                    "field 'tz_offset' must be a signed integer".to_string(),
                )
            })?;
            i32::try_from(number).map_err(|_| {
                ServiceError::InvalidArgument("tz_offset is out of range".to_string())
            })?
        }
    };
    validate_tz_offset_secs(value, "tz_offset")
}

fn parse_session_filter(req: &Value) -> Result<Option<String>, ServiceError> {
    match session_lookup(req, &["filter"]) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(Value::Array(parts)) => {
            let mut collected = Vec::with_capacity(parts.len());
            for (idx, part) in parts.iter().enumerate() {
                let s = part.as_str().ok_or_else(|| {
                    ServiceError::InvalidArgument(format!("field 'filter[{idx}]' must be a string"))
                })?;
                collected.push(s);
            }
            Ok(Some(collected.join(" ")))
        }
        Some(_) => Err(ServiceError::InvalidArgument(
            "field 'filter' must be a string or an array of strings".to_string(),
        )),
    }
}

fn parse_session_cursor(req: &Value) -> Result<Option<String>, ServiceError> {
    match session_lookup(req, &["cursor"]) {
        None => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(Value::String(_)) => Err(ServiceError::InvalidArgument(
            "field 'cursor' must not be empty".to_string(),
        )),
        Some(_) => Err(ServiceError::InvalidArgument(
            "field 'cursor' must be a string".to_string(),
        )),
    }
}

fn session_open(
    service: &CoreService,
    open_options: &OpenCliOptions,
    req: &Value,
    opened: &mut Vec<SourceId>,
) -> Result<Value, ServiceError> {
    let path = session_string_strict(req, &["path"])?
        .ok_or_else(|| ServiceError::InvalidArgument("open requires 'path'".to_string()))?;
    let zero_copy =
        session_bool_strict(req, &["zero_copy", "zeroCopy"])?.unwrap_or(open_options.zero_copy);
    let copy_dir = session_string_strict(req, &["copy_dir", "copyDir"])?
        .or_else(|| open_options.copy_dir.clone());
    let auto_link = match session_bool_strict(req, &["auto_link_companions", "autoLinkCompanions"])?
    {
        Some(value) => value,
        None => {
            if session_bool_strict(req, &["no_auto_link_companions"])?.unwrap_or(false) {
                false
            } else {
                open_options.auto_link_companions
            }
        }
    };
    let mode = build_open_mode(zero_copy, copy_dir);
    // DS-25: Global `--sqlcipher-*` options must not be silently ignored by
    // session `open`; route to encrypted open when a key is configured and
    // reject non-key SQLCipher option combinations explicitly.
    let info = if open_options.sqlcipher.key.is_some() {
        let params = build_sqlcipher_params(service, &open_options.sqlcipher)?;
        service.open_sqlcipher(&path, mode, params)?
    } else if open_options.sqlcipher.has_non_key_options() {
        return Err(ServiceError::InvalidArgument(
            "--sqlcipher-key is required when other SQLCipher options are specified".to_string(),
        ));
    } else {
        service.open_with_options(&path, mode, auto_link)?
    };
    opened.push(info.id.clone());
    serde_json::to_value(info).map_err(Into::into)
}

fn session_open_sqlcipher(
    service: &CoreService,
    open_options: &OpenCliOptions,
    req: &Value,
    opened: &mut Vec<SourceId>,
) -> Result<Value, ServiceError> {
    let path = session_string_strict(req, &["path"])?.ok_or_else(|| {
        ServiceError::InvalidArgument("open_sqlcipher requires 'path'".to_string())
    })?;
    let mut sql = open_options.sqlcipher.clone();
    if let Some(key) = session_string_strict(req, &["key"])? {
        sql.key = Some(key);
    }
    if let Some(preset) = session_string_strict(req, &["preset", "sqlcipher_preset"])? {
        sql.preset = Some(preset);
    }
    if let Some(value) = session_bool_strict(req, &["key_is_raw_hex", "raw_hex"])? {
        sql.key_is_raw_hex = Some(value);
    }
    if let Some(value) = session_u32_opt(req, &["cipher_compatibility", "compatibility"])? {
        sql.cipher_compatibility = Some(u8::try_from(value).map_err(|_| {
            ServiceError::InvalidArgument("cipher_compatibility is out of range".to_string())
        })?);
    }
    if let Some(value) = session_u32_opt(req, &["kdf_iter"])? {
        sql.kdf_iter = Some(value);
    }
    if let Some(value) = session_u32_opt(req, &["page_size", "cipher_page_size"])? {
        sql.page_size = Some(value);
    }
    if let Some(value) = session_string_strict(req, &["hmac_algo", "hmac_algorithm"])? {
        sql.hmac_algo = Some(value);
    }
    if let Some(value) = session_string_strict(req, &["kdf_algo", "kdf_algorithm"])? {
        sql.kdf_algo = Some(value);
    }
    if let Some(value) = session_u32_opt(
        req,
        &["plaintext_header_size", "cipher_plaintext_header_size"],
    )? {
        sql.plaintext_header_size = Some(value);
    }
    let params = build_sqlcipher_params(service, &sql)?;
    let zero_copy =
        session_bool_strict(req, &["zero_copy", "zeroCopy"])?.unwrap_or(open_options.zero_copy);
    let copy_dir = session_string_strict(req, &["copy_dir", "copyDir"])?
        .or_else(|| open_options.copy_dir.clone());
    let info = service.open_sqlcipher(&path, build_open_mode(zero_copy, copy_dir), params)?;
    opened.push(info.id.clone());
    serde_json::to_value(info).map_err(Into::into)
}

fn session_schema(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let dataset = session_string(req, &["dataset", "dataset_id"])
        .ok_or_else(|| ServiceError::InvalidArgument("schema requires 'dataset'".to_string()))?;
    let schema = service.schema(&sid, &DatasetId::new(dataset))?;
    serde_json::to_value(schema).map_err(Into::into)
}

fn session_rows(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let dataset = session_string(req, &["dataset", "dataset_id"])
        .ok_or_else(|| ServiceError::InvalidArgument("rows requires 'dataset'".to_string()))?;
    let filter = parse_session_filter(req)?;
    let sort = parse_session_sort(session_lookup(req, &["sort"]))?;
    let limit = session_u32_or(req, &["limit", "page_size"], 20)?;
    let cursor = parse_session_cursor(req)?;
    let tz_offset = session_tz_offset(req)?;
    let query_id = service.query(QueryRequest {
        source_id: sid,
        dataset_id: DatasetId::new(dataset),
        filter,
        sort,
        page_size: Some(limit),
        tz_offset_secs: Some(tz_offset),
    })?;
    let page = service.fetch(&query_id, cursor, limit)?;
    serde_json::to_value(page).map_err(Into::into)
}

fn session_validate_filter(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let dataset = session_string(req, &["dataset", "dataset_id"]).ok_or_else(|| {
        ServiceError::InvalidArgument("validate_filter requires 'dataset'".to_string())
    })?;
    let expr = session_string(req, &["expr"]).ok_or_else(|| {
        ServiceError::InvalidArgument("validate_filter requires 'expr'".to_string())
    })?;
    let validation = service.validate_filter(&expr, &sid, &DatasetId::new(dataset))?;
    serde_json::to_value(validation).map_err(Into::into)
}

fn session_tree(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let dataset = match session_string_strict(req, &["dataset", "dataset_id"])? {
        Some(dataset) => dataset,
        None => {
            let datasets = service.list_datasets(&sid)?;
            let first = datasets
                .first()
                .ok_or_else(|| ServiceError::NotFound("source exposes no datasets".to_string()))?;
            first.id.as_str().to_string()
        }
    };
    let tree = service.get_tree(&sid, &DatasetId::new(dataset))?;
    serde_json::to_value(tree).map_err(Into::into)
}

fn parse_session_target(req: &Value, source_id: &SourceId) -> Result<RawTarget, ServiceError> {
    if let Some(target) = req.get("target") {
        if target.is_null() {
            return Ok(RawTarget::SourceMain(source_id.clone()));
        }
        if target.is_object() {
            let parsed: RawTarget = serde_json::from_value(target.clone()).map_err(|e| {
                ServiceError::InvalidArgument(format!("invalid target object: {e}"))
            })?;
            return Ok(parsed);
        }
        if let Some(name) = target.as_str() {
            return match name.trim().to_ascii_lowercase().as_str() {
                "" | "main" | "source_main" | "sourcemain" => {
                    Ok(RawTarget::SourceMain(source_id.clone()))
                }
                "wal" | "source_wal" | "sourcewal" => Ok(RawTarget::SourceWal(source_id.clone())),
                "blob" => {
                    let blob_id = session_string(req, &["blob_id", "blobId"]).ok_or_else(|| {
                        ServiceError::InvalidArgument(
                            "target 'blob' requires 'blob_id'".to_string(),
                        )
                    })?;
                    Ok(RawTarget::Blob(BlobRefId::new(blob_id)))
                }
                other => Err(ServiceError::InvalidArgument(format!(
                    "unknown target '{other}' (expected main, wal or blob)"
                ))),
            };
        }
        return Err(ServiceError::InvalidArgument(format!(
            "invalid target: {target}"
        )));
    }
    Ok(RawTarget::SourceMain(source_id.clone()))
}

fn session_hex(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let raw_target = parse_session_target(req, &sid)?;
    let offset = session_u64_strict(req, &["offset"])?.unwrap_or(0);
    let len_u64 = session_u64_strict(req, &["len", "length"])?.unwrap_or(256);
    let len = usize::try_from(len_u64).map_err(|_| {
        ServiceError::InvalidArgument("field 'len' is out of usize range".to_string())
    })?;
    let size = service.raw_size(&raw_target)?;
    let bytes = service.raw_read(&raw_target, offset, len)?;
    let target_label = match &raw_target {
        RawTarget::SourceMain(_) => "main",
        RawTarget::SourceWal(_) => "wal",
        RawTarget::Blob(_) => "blob",
    };
    Ok(serde_json::json!({
        "source_id": sid,
        "target": target_label,
        "offset": offset,
        "len": bytes.len(),
        "size": size,
        "hex": encode_hex(&bytes),
    }))
}

fn parse_encodings_value(value: &Value) -> Result<Vec<String>, ServiceError> {
    match value {
        Value::String(raw) => {
            let list = raw
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>();
            if list.is_empty() {
                Err(ServiceError::InvalidArgument(
                    "field 'encodings' must not be empty".to_string(),
                ))
            } else {
                Ok(list)
            }
        }
        Value::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| {
                        ServiceError::InvalidArgument(format!(
                            "field 'encodings[{idx}]' must be a string"
                        ))
                    })?
                    .trim();
                if s.is_empty() {
                    return Err(ServiceError::InvalidArgument(format!(
                        "field 'encodings[{idx}]' must not be empty"
                    )));
                }
                list.push(s.to_string());
            }
            if list.is_empty() {
                Err(ServiceError::InvalidArgument(
                    "field 'encodings' must not be empty".to_string(),
                ))
            } else {
                Ok(list)
            }
        }
        _ => Err(ServiceError::InvalidArgument(
            "field 'encodings' must be a string or an array of strings".to_string(),
        )),
    }
}

fn apply_regex_ignore_case(pattern: &str) -> String {
    if pattern.starts_with("(?i)") && !pattern.contains("(?-i") {
        pattern.to_string()
    } else {
        format!("(?i:{pattern})")
    }
}

fn build_search_mode_from_shorthand(
    mode_name: &str,
    mode_scope: Option<&Value>,
    req: &Value,
) -> Result<ByteSearchMode, ServiceError> {
    let pattern = mode_scope
        .and_then(|scope| value_lookup(scope, &["pattern", "query", "text", "hex", "regex"]))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| session_string(req, &["pattern", "query", "text", "hex", "regex"]))
        .ok_or_else(|| {
            ServiceError::InvalidArgument(format!("search mode '{mode_name}' requires 'pattern'"))
        })?;
    let mode_key = mode_name.trim().to_ascii_lowercase().replace('-', "_");
    let ignore_case = match mode_scope
        .and_then(|scope| value_lookup(scope, &["ascii_case_insensitive", "ignore_case"]))
    {
        Some(value) => value_bool_strict(value, "ignore_case")?,
        None => {
            session_bool_strict(req, &["ignore_case", "ascii_case_insensitive"])?.unwrap_or(false)
        }
    };
    match mode_key.as_str() {
        "text" | "bytetext" | "byte_text" => {
            let encodings = match mode_scope.and_then(|scope| value_lookup(scope, &["encodings"])) {
                Some(value) => parse_encodings_value(value)?,
                None => match session_lookup(req, &["encodings"]) {
                    Some(value) => parse_encodings_value(value)?,
                    None => vec!["utf-8".to_string()],
                },
            };
            Ok(ByteSearchMode::Text {
                pattern,
                encodings,
                ascii_case_insensitive: ignore_case,
            })
        }
        "hex" | "hexpattern" | "hex_pattern" => Ok(ByteSearchMode::HexPattern { pattern }),
        "regex" | "byteregex" | "byte_regex" => {
            let mut pattern = pattern;
            if ignore_case {
                pattern = apply_regex_ignore_case(&pattern);
            }
            let max_match_len_u64 =
                match mode_scope.and_then(|scope| value_lookup(scope, &["max_match_len"])) {
                    Some(value) => value_u64_strict(value, "max_match_len")?,
                    None => session_u64_strict(req, &["max_match_len"])?.unwrap_or(4096),
                };
            let max_match_len = usize::try_from(max_match_len_u64).map_err(|_| {
                ServiceError::InvalidArgument("field 'max_match_len' is out of usize range".into())
            })?;
            Ok(ByteSearchMode::ByteRegex {
                pattern,
                max_match_len,
            })
        }
        other => Err(ServiceError::InvalidArgument(format!(
            "unknown search mode '{other}'"
        ))),
    }
}

fn parse_session_search_mode(req: &Value) -> Result<ByteSearchMode, ServiceError> {
    if let Some(mode_value) = session_lookup(req, &["mode"]) {
        if let Some(mode_name) = mode_value.as_str() {
            return build_search_mode_from_shorthand(mode_name, None, req);
        }
        if mode_value.is_object() {
            if let Ok(parsed) = serde_json::from_value::<ByteSearchMode>(mode_value.clone()) {
                return Ok(parsed);
            }
            if let Some(mode_name) =
                value_lookup(mode_value, &["type", "kind", "mode"]).and_then(Value::as_str)
            {
                return build_search_mode_from_shorthand(mode_name, Some(mode_value), req);
            }
            if let Some((key, inner)) = mode_value
                .as_object()
                .and_then(|object| object.iter().next())
            {
                if inner.is_object() {
                    return build_search_mode_from_shorthand(key, Some(inner), req);
                }
            }
            return Err(ServiceError::InvalidArgument(
                "unsupported search mode object".to_string(),
            ));
        }
        return Err(ServiceError::InvalidArgument(format!(
            "invalid search mode: {mode_value}"
        )));
    }
    if session_lookup(req, &["pattern", "query", "text", "hex", "regex"]).is_some() {
        return build_search_mode_from_shorthand("text", None, req);
    }
    Err(ServiceError::InvalidArgument(
        "search requires 'mode'".to_string(),
    ))
}

fn session_search(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let raw_target = parse_session_target(req, &sid)?;
    let mode = parse_session_search_mode(req)?;
    let limit = session_u32_or(req, &["limit"], 50)?;
    let search_id = service.byte_search(&raw_target, mode)?;
    let page = service.search_hits(&search_id, 0, limit)?;
    Ok(serde_json::json!({
        "search_id": search_id,
        "rows": page.rows,
        "next_cursor": page.next_cursor,
        "has_more": page.has_more,
        "total_estimate": page.total_estimate,
        "type_mismatch_count": page.type_mismatch_count,
    }))
}

fn parse_format_arg(raw: &str) -> Result<FormatArg, ServiceError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "csv" => Ok(FormatArg::Csv),
        "jsonl" | "jsonlines" | "json-lines" | "json_lines" | "ndjson" => Ok(FormatArg::Jsonl),
        other => Err(ServiceError::InvalidArgument(format!(
            "unknown export format '{other}' (expected csv or jsonl)"
        ))),
    }
}

fn parse_blob_mode_arg(raw: &str) -> Result<BlobModeArg, ServiceError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hex" => Ok(BlobModeArg::Hex),
        "base64" | "b64" => Ok(BlobModeArg::Base64),
        "skip" | "none" => Ok(BlobModeArg::Skip),
        other => Err(ServiceError::InvalidArgument(format!(
            "unknown blob mode '{other}' (expected hex, base64 or skip)"
        ))),
    }
}

fn export_meta_path(out: &Path) -> PathBuf {
    let mut meta = std::ffi::OsString::from(out.as_os_str());
    meta.push(".meta.json");
    PathBuf::from(meta)
}

/// GLM-20: CLI overwrite gate. Rejects existing `<out>` (and CSV `<out>.meta.json`)
/// unless `--force` was supplied. Evidence-path protection remains in `core-app`.
fn check_export_overwrite_gate(
    out: &Path,
    format: FormatArg,
    force: bool,
) -> Result<(), ServiceError> {
    if force {
        return Ok(());
    }
    let mut targets = vec![out.to_path_buf()];
    if matches!(format, FormatArg::Csv) {
        targets.push(export_meta_path(out));
    }
    for target in targets {
        if target.exists() {
            return Err(ServiceError::PermissionDenied(format!(
                "export target already exists: {}; re-run with --force to overwrite",
                target.display()
            )));
        }
    }
    Ok(())
}

fn export_parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// GLM-21: whether the export target resolves to the same directory as the
/// opened original evidence file.
fn is_output_in_evidence_dir(out: &Path, evidence_path: &str) -> bool {
    let out_parent = export_parent_dir(out);
    let evidence_parent = export_parent_dir(Path::new(evidence_path));
    match (
        std::fs::canonicalize(out_parent),
        std::fs::canonicalize(evidence_parent),
    ) {
        (Ok(out_dir), Ok(evidence_dir)) => out_dir == evidence_dir,
        _ => out_parent == evidence_parent,
    }
}

fn warn_if_export_in_evidence_dir(out: &Path, evidence_path: &str) {
    if is_output_in_evidence_dir(out, evidence_path) {
        eprintln!(
            "警告：导出目标目录与原始检材所在目录相同（{}），将在检材目录写入新的导出文件；请确认目标不是检材或伴生文件。Warning: exporting into the original evidence directory ({}); ensure the target is not evidence or a companion file.",
            export_parent_dir(out).display(),
            evidence_path
        );
    }
}

fn session_export(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    // N-20 / N-30: wait for SHA-256 readiness by default (callers may opt out with
    // `wait_hash: false` or bound waiting via `hash_timeout_secs`).
    let wait_hash = session_bool_strict(req, &["wait_hash", "waitHash"])?.unwrap_or(true);
    let timeout_secs = session_u64_strict(req, &["hash_timeout_secs", "hashTimeoutSecs"])?;
    if wait_hash {
        wait_hash_with_options(service, &sid, timeout_secs, false, true)?;
    }
    let dataset = session_string(req, &["dataset", "dataset_id"])
        .ok_or_else(|| ServiceError::InvalidArgument("export requires 'dataset'".to_string()))?;
    let out = session_string(req, &["out", "output_path"])
        .ok_or_else(|| ServiceError::InvalidArgument("export requires 'out'".to_string()))?;
    let format = parse_format_arg(
        &session_string_strict(req, &["format"])?.unwrap_or_else(|| "csv".to_string()),
    )?;
    let blob_mode = parse_blob_mode_arg(
        &session_string_strict(req, &["blob_mode"])?.unwrap_or_else(|| "hex".to_string()),
    )?;
    let filter = parse_session_filter(req)?;
    let sort = parse_session_sort(session_lookup(req, &["sort"]))?;
    let tz_offset = session_tz_offset(req)?;
    let query_id = service.query(QueryRequest {
        source_id: sid,
        dataset_id: DatasetId::new(dataset),
        filter,
        sort,
        page_size: None,
        tz_offset_secs: Some(tz_offset),
    })?;
    let options = ExportOptions {
        output_path: Some(out),
        include_metadata_header: false,
        include_decoded_timestamps: true,
        timezone: format!("UTC{}", offset_label(tz_offset)),
        blob_mode: blob_mode.into_blob_mode(),
        limit: None,
    };
    let result = service
        .export(&query_id, format.into_format(), options)
        .map_err(|err| {
            if !wait_hash && is_hash_not_ready_error(&err) {
                append_invalid_arg_hint(
                    err,
                    "call {\"cmd\":\"wait_hash\"} first or omit wait_hash:false",
                )
            } else {
                err
            }
        })?;
    serde_json::to_value(result).map_err(Into::into)
}

fn session_wait_hash(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let state = service.wait_hash(&sid)?;
    serde_json::to_value(state).map_err(Into::into)
}

fn session_info(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    // Default to waiting for a clean final hash state; explicit
    // `wait_hash: false` returns the current snapshot without blocking.
    let hash_status = if session_bool_strict(req, &["wait_hash", "waitHash"])?.unwrap_or(true) {
        service.wait_hash(&sid)?
    } else {
        service.hash_status(&sid)?
    };
    let source_info = service
        .list_sources()?
        .into_iter()
        .find(|source| source.id == sid)
        .ok_or_else(|| ServiceError::NotFound(format!("evidence source is not open: {sid}")))?;
    Ok(serde_json::json!({
        "source_info": source_info,
        "hash_status": hash_status,
    }))
}

fn parse_decode_blob_descriptor(req: &Value) -> Result<Option<(String, String)>, ServiceError> {
    let desc_opt = session_string_strict(req, &["descriptor_path", "descriptor"])?;
    let msg_opt = session_string_strict(req, &["message", "message_name"])?;
    match (desc_opt, msg_opt) {
        (Some(desc_path), Some(msg_name)) => {
            if desc_path.trim().is_empty() {
                return Err(ServiceError::InvalidArgument(
                    "'descriptor_path' must not be empty".to_string(),
                ));
            }
            if msg_name.trim().is_empty() {
                return Err(ServiceError::InvalidArgument(
                    "'message' must not be empty when 'descriptor_path' is specified".to_string(),
                ));
            }
            Ok(Some((desc_path, msg_name)))
        }
        (Some(_), None) => Err(ServiceError::InvalidArgument(
            "'message' is required when 'descriptor_path' is specified".to_string(),
        )),
        (None, Some(_)) => Err(ServiceError::InvalidArgument(
            "'descriptor_path' is required when 'message' is specified".to_string(),
        )),
        (None, None) => Ok(None),
    }
}

fn session_decode_blob(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let max_depth = session_u32_or(req, &["max_depth", "maxDepth"], 4)?;
    let descriptor = parse_decode_blob_descriptor(req)?;
    let blob_id = session_string_strict(req, &["blob_id", "blobId"])?;
    let source_id = session_string_strict(req, &["source_id"])?;
    let target = if let Some(blob_id) = blob_id {
        RawTarget::Blob(BlobRefId::new(blob_id))
    } else {
        let sid = SourceId::new(source_id.unwrap_or_default());
        if sid.as_str().is_empty() {
            return Err(ServiceError::InvalidArgument(
                "decode_blob requires 'source_id' or 'blob_id'".to_string(),
            ));
        }
        parse_session_target(req, &sid)?
    };
    let nodes = match descriptor {
        Some((desc_path, msg_name)) => service.decode_blob_with_descriptor(
            &target,
            std::path::Path::new(&desc_path),
            &msg_name,
        )?,
        None => service.decode_blob(&target, max_depth)?,
    };
    serde_json::to_value(nodes).map_err(Into::into)
}

fn session_recover_deleted(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let max_pages = session_u32_or(req, &["max_pages"], 512)?;
    let max_results_u64 = session_u64_strict(req, &["max_results"])?.unwrap_or(500);
    let max_results = usize::try_from(max_results_u64).map_err(|_| {
        ServiceError::InvalidArgument("field 'max_results' is out of usize range".to_string())
    })?;
    let query = session_string_strict(req, &["query"])?;
    let include_records_summary = session_bool_strict(req, &["records"])?.unwrap_or(false);
    let report =
        service.recover_deleted_report_filtered(&sid, max_pages, max_results, query.as_deref())?;
    let truncated = report.truncated_pages || report.truncated_results || report.wal_truncated;
    let record_count = report.records.len();
    let records_truncated = report.records_truncated;
    let mut val = serde_json::to_value(&report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("source_id".to_string(), serde_json::json!(sid));
        obj.insert("max_pages_budget".to_string(), serde_json::json!(max_pages));
        obj.insert("truncated".to_string(), serde_json::json!(truncated));
        obj.insert("records_count".to_string(), serde_json::json!(record_count));
        if include_records_summary {
            obj.insert(
                "records_summary".to_string(),
                serde_json::json!({
                    "record_count": record_count,
                    "records_truncated": records_truncated,
                }),
            );
        }
    }
    Ok(val)
}

fn session_search_log(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let query = session_string(req, &["query"])
        .ok_or_else(|| ServiceError::InvalidArgument("search_log requires 'query'".to_string()))?;
    let is_regex = session_bool_strict(req, &["is_regex", "regex"])?.unwrap_or(false);
    let ignore_case = session_bool_strict(req, &["ignore_case"])?.unwrap_or(false);
    let strip_ansi = session_bool_strict(req, &["strip_ansi"])?.unwrap_or(true);
    let max_matches = session_u32_or(req, &["max_matches", "max_results"], 200)?;
    let result =
        service.search_log(&sid, &query, is_regex, ignore_case, strip_ansi, max_matches)?;
    serde_json::to_value(result).map_err(Into::into)
}

fn session_read_log_window(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let offset = session_u64_strict(req, &["offset", "byte_offset"])?.ok_or_else(|| {
        ServiceError::InvalidArgument("read_log_window requires 'offset'".to_string())
    })?;
    let before = session_u32_or(req, &["before"], 10)?;
    let after = session_u32_or(req, &["after"], 10)?;
    let strip_ansi = session_bool_strict(req, &["strip_ansi"])?.unwrap_or(true);
    let line_no = session_u64_strict(req, &["line_no", "line_no_hint"])?;
    let resolved_line_no = resolve_read_log_line_no(service, &sid, offset, line_no, true)?;
    let lines = read_log_window_with_context(
        service,
        &sid,
        offset,
        resolved_line_no,
        before,
        after,
        strip_ansi,
    )?;
    serde_json::to_value(lines).map_err(Into::into)
}

fn session_extract_strings(service: &CoreService, req: &Value) -> Result<Value, ServiceError> {
    let sid = session_source_id(req);
    let target = parse_session_target(req, &sid)?;
    let encoding =
        session_string_strict(req, &["encoding"])?.unwrap_or_else(|| "utf-8".to_string());
    let min_len = session_u32_or(req, &["min_len"], 4)?;
    let max_results = session_u32_or(req, &["max_results"], 500)?;
    let start_offset = session_u64_strict(req, &["start_offset"])?.unwrap_or(0);
    let max_scan_bytes = session_u32_or(req, &["max_scan_bytes"], DEFAULT_EXTRACT_SCAN_BYTES)?;
    let strings = service.extract_strings(
        &target,
        &encoding,
        min_len,
        max_results,
        start_offset,
        max_scan_bytes,
    )?;
    serde_json::to_value(strings).map_err(Into::into)
}

fn parse_session_sort(value: Option<&Value>) -> Result<Vec<SortSpec>, ServiceError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(raw) => Ok(vec![parse_sort_spec(raw)?]),
        Value::Array(items) => items.iter().map(parse_sort_item).collect(),
        Value::Object(_) => Ok(vec![parse_sort_item(value)?]),
        other => Err(ServiceError::InvalidArgument(format!(
            "invalid sort specification: {other}"
        ))),
    }
}

fn parse_sort_item(item: &Value) -> Result<SortSpec, ServiceError> {
    match item {
        Value::String(raw) => parse_sort_spec(raw),
        Value::Object(object) => {
            let field = object
                .get("field")
                .or_else(|| object.get("column"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ServiceError::InvalidArgument("sort object requires string 'field'".to_string())
                })?;
            let dir = match object
                .get("dir")
                .or_else(|| object.get("direction"))
                .or_else(|| object.get("order"))
            {
                None | Some(Value::Null) => SortDir::Asc,
                Some(Value::String(raw)) => parse_sort_dir(raw)?,
                Some(other) => {
                    return Err(ServiceError::InvalidArgument(format!(
                        "invalid sort direction: {other}"
                    )))
                }
            };
            if field.trim().is_empty() {
                return Err(ServiceError::InvalidArgument(
                    "sort field must not be empty".to_string(),
                ));
            }
            Ok(SortSpec {
                field: field.trim().to_string(),
                dir,
            })
        }
        other => Err(ServiceError::InvalidArgument(format!(
            "invalid sort item: {other}"
        ))),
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

fn error_json_fallback(error: &ServiceError) -> String {
    serde_json::json!({
        "kind": "Internal",
        "message": error.to_string(),
    })
    .to_string()
}

fn report_error(json: bool, error: &ServiceError) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(error) {
            Ok(text) => eprintln!("{text}"),
            Err(_) => eprintln!("{}", error_json_fallback(error)),
        }
    } else {
        eprintln!("error: {error}");
    }
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sort_spec_handles_directions_and_defaults() {
        let asc = parse_sort_spec("col:asc").unwrap();
        assert_eq!(asc.field, "col");
        assert_eq!(asc.dir, SortDir::Asc);

        let desc = parse_sort_spec("col:desc").unwrap();
        assert_eq!(desc.field, "col");
        assert_eq!(desc.dir, SortDir::Desc);

        let default_asc = parse_sort_spec("col").unwrap();
        assert_eq!(default_asc.field, "col");
        assert_eq!(default_asc.dir, SortDir::Asc);

        let case_insensitive = parse_sort_spec("col:DESC").unwrap();
        assert_eq!(case_insensitive.dir, SortDir::Desc);

        let invalid = parse_sort_spec("col:sideways");
        assert!(matches!(invalid, Err(ServiceError::InvalidArgument(_))));

        let empty = parse_sort_spec("   ");
        assert!(matches!(empty, Err(ServiceError::InvalidArgument(_))));
    }

    #[test]
    fn resolve_read_log_line_no_counts_small_file_and_respects_explicit_hint() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "futileviewer_cli_n16_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&root).expect("create temp root");
        let path = root.join("sample.log");
        std::fs::write(&path, b"line1\nline2\nline3\nline4\n").expect("write log fixture");
        let service =
            CoreService::new(Some(root.join("sidecar"))).expect("service with temp sidecar");
        let info = service
            .open(&path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
            .expect("open text source");
        let offset = 12u64; // start of "line3"
        assert_eq!(
            resolve_read_log_line_no(&service, &info.id, offset, None, false)
                .expect("auto line number"),
            3
        );
        assert_eq!(
            resolve_read_log_line_no(&service, &info.id, offset, Some(7), false)
                .expect("explicit line number"),
            7
        );
        let _ = service.close_fast_on_exit(&info.id);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_parses_rows_sort_specs() {
        let cli = Cli::try_parse_from([
            "futileviewer-cli",
            "rows",
            "sample.sqlite",
            "notes",
            "--sort",
            "id:desc",
            "--sort",
            "title",
        ])
        .unwrap();
        match cli.command {
            Command::Rows { sort, .. } => {
                assert_eq!(sort, vec!["id:desc".to_string(), "title".to_string()]);
            }
            other => panic!("expected rows command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_recover_deleted_query_and_records() {
        let cli = Cli::try_parse_from([
            "futileviewer-cli",
            "recover-deleted",
            "sample.sqlite",
            "--query",
            "needle",
            "--records",
            "--max-pages",
            "8",
            "--max-results",
            "20",
        ])
        .unwrap();
        match cli.command {
            Command::RecoverDeleted {
                query,
                records,
                max_pages,
                max_results,
                ..
            } => {
                assert_eq!(query.as_deref(), Some("needle"));
                assert!(records);
                assert_eq!(max_pages, 8);
                assert_eq!(max_results, 20);
            }
            other => panic!("expected recover-deleted command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_search_log_read_log_window_and_extract_strings() {
        let search_cli = Cli::try_parse_from([
            "futileviewer-cli",
            "search-log",
            "app.log",
            "--query",
            "error",
            "--regex",
            "--ignore-case",
            "--max-matches",
            "42",
        ])
        .unwrap();
        match search_cli.command {
            Command::SearchLog {
                path,
                query,
                regex,
                ignore_case,
                strip_ansi,
                no_strip_ansi,
                max_matches,
            } => {
                assert_eq!(path, "app.log");
                assert_eq!(query, "error");
                assert!(regex);
                assert!(ignore_case);
                assert!(!strip_ansi);
                assert!(!no_strip_ansi);
                assert_eq!(max_matches, 42);
            }
            other => panic!("expected search-log command, got {other:?}"),
        }

        let window_cli = Cli::try_parse_from([
            "futileviewer-cli",
            "read-log-window",
            "app.log",
            "--offset",
            "128",
            "--before",
            "3",
            "--after",
            "5",
        ])
        .unwrap();
        match window_cli.command {
            Command::ReadLogWindow {
                path,
                offset,
                line_no,
                before,
                after,
                strip_ansi,
                no_strip_ansi,
            } => {
                assert_eq!(path, "app.log");
                assert_eq!(offset, 128);
                assert_eq!(line_no, None);
                assert_eq!(before, 3);
                assert_eq!(after, 5);
                assert!(!strip_ansi);
                assert!(!no_strip_ansi);
            }
            other => panic!("expected read-log-window command, got {other:?}"),
        }

        let window_with_line_cli = Cli::try_parse_from([
            "futileviewer-cli",
            "read-log-window",
            "app.log",
            "--offset",
            "128",
            "--line-no",
            "7",
        ])
        .unwrap();
        match window_with_line_cli.command {
            Command::ReadLogWindow { line_no, .. } => {
                assert_eq!(line_no, Some(7));
            }
            other => panic!("expected read-log-window command, got {other:?}"),
        }

        let strings_cli = Cli::try_parse_from([
            "futileviewer-cli",
            "extract-strings",
            "dump.bin",
            "--target",
            "wal",
            "--encoding",
            "utf-16le",
            "--min-len",
            "6",
            "--max-results",
            "20",
        ])
        .unwrap();
        match strings_cli.command {
            Command::ExtractStrings {
                path,
                target,
                encoding,
                min_len,
                max_results,
                start_offset,
                max_scan_bytes,
            } => {
                assert_eq!(path, "dump.bin");
                assert!(matches!(target, TargetArg::Wal));
                assert_eq!(encoding, "utf-16le");
                assert_eq!(min_len, 6);
                assert_eq!(max_results, 20);
                assert_eq!(start_offset, 0);
                assert_eq!(max_scan_bytes, DEFAULT_EXTRACT_SCAN_BYTES);
            }
            other => panic!("expected extract-strings command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_export_sort_key_file_and_extract_strings_bounds() {
        let export_cli = Cli::try_parse_from([
            "futileviewer-cli",
            "export",
            "sample.db",
            "notes",
            "--out",
            "out.csv",
            "--sort",
            "title:desc",
            "--sort",
            "id",
        ])
        .unwrap();
        match export_cli.command {
            Command::Export { sort, .. } => {
                assert_eq!(sort, vec!["title:desc".to_string(), "id".to_string()]);
            }
            other => panic!("expected export command, got {other:?}"),
        }

        let key_cli = Cli::try_parse_from([
            "futileviewer-cli",
            "--sqlcipher-key-file",
            "key.txt",
            "info",
            "sample.db",
        ])
        .unwrap();
        assert_eq!(
            key_cli
                .sqlcipher_key_file
                .map(|path| path.to_string_lossy().into_owned()),
            Some("key.txt".to_string())
        );

        let strings_cli = Cli::try_parse_from([
            "futileviewer-cli",
            "extract-strings",
            "dump.bin",
            "--start-offset",
            "4096",
            "--max-scan-bytes",
            "8192",
        ])
        .unwrap();
        match strings_cli.command {
            Command::ExtractStrings {
                start_offset,
                max_scan_bytes,
                ..
            } => {
                assert_eq!(start_offset, 4096);
                assert_eq!(max_scan_bytes, 8192);
            }
            other => panic!("expected extract-strings command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_global_open_and_sqlcipher_options() {
        let cli = Cli::try_parse_from([
            "futileviewer-cli",
            "--no-auto-link-companions",
            "--sqlcipher-key",
            "secret",
            "--sqlcipher-preset",
            "sqlcipher4",
            "--sqlcipher-kdf-iter",
            "64000",
            "--sqlcipher-page-size",
            "1024",
            "--sqlcipher-hmac-algo",
            "HMAC_SHA512",
            "--sqlcipher-kdf-algo",
            "PBKDF2_HMAC_SHA512",
            "--sqlcipher-plaintext-header-size",
            "0",
            "--copy-dir",
            "copies",
            "info",
            "sample.db",
        ])
        .unwrap();
        assert!(cli.no_auto_link_companions);
        assert_eq!(cli.sqlcipher_key.as_deref(), Some("secret"));
        assert_eq!(cli.sqlcipher_preset.as_deref(), Some("sqlcipher4"));
        assert_eq!(cli.sqlcipher_kdf_iter, Some(64_000));
        assert_eq!(cli.sqlcipher_page_size, Some(1024));
        assert_eq!(cli.sqlcipher_hmac_algo.as_deref(), Some("HMAC_SHA512"));
        assert_eq!(
            cli.sqlcipher_kdf_algo.as_deref(),
            Some("PBKDF2_HMAC_SHA512")
        );
        assert_eq!(cli.sqlcipher_plaintext_header_size, Some(0));
        assert_eq!(
            cli.copy_dir.map(|p| p.to_string_lossy().into_owned()),
            Some("copies".to_string())
        );
        match cli.command {
            Command::Info { path } => assert_eq!(path, "sample.db"),
            other => panic!("expected info command, got {other:?}"),
        }
    }

    fn encode_varint(value: u64) -> Vec<u8> {
        if value <= 0x7f {
            return vec![value as u8];
        }
        if value <= 0x3fff {
            return vec![((value >> 7) as u8) | 0x80, (value & 0x7f) as u8];
        }
        if value <= 0x1f_ffff {
            return vec![
                ((value >> 14) as u8) | 0x80,
                (((value >> 7) & 0x7f) as u8) | 0x80,
                (value & 0x7f) as u8,
            ];
        }
        vec![
            ((value >> 21) as u8) | 0x80,
            (((value >> 14) & 0x7f) as u8) | 0x80,
            (((value >> 7) & 0x7f) as u8) | 0x80,
            (value & 0x7f) as u8,
        ]
    }

    fn put_be_u16(buffer: &mut [u8], offset: usize, value: u16) {
        buffer[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn put_be_u32(buffer: &mut [u8], offset: usize, value: u32) {
        buffer[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn text_field(text: &str) -> (u64, Vec<u8>) {
        (13 + 2 * text.len() as u64, text.as_bytes().to_vec())
    }

    fn int_field(value: u8) -> (u64, Vec<u8>) {
        (1, vec![value])
    }

    fn build_record(fields: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut serial_types = Vec::new();
        let mut body = Vec::new();
        for (serial_type, bytes) in fields {
            serial_types.extend(encode_varint(*serial_type));
            body.extend_from_slice(bytes);
        }
        let mut header_size = 1 + serial_types.len();
        let header_varint = loop {
            let encoded = encode_varint(header_size as u64);
            let new_size = encoded.len() + serial_types.len();
            if new_size == header_size {
                break encoded;
            }
            header_size = new_size;
        };
        let mut record = header_varint;
        record.extend_from_slice(&serial_types);
        record.extend_from_slice(&body);
        record
    }

    fn build_table_leaf_page(header_offset: usize, cells: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut page = vec![0u8; 4096];
        page[header_offset] = 0x0d;
        put_be_u16(&mut page, header_offset + 1, 0);
        put_be_u16(&mut page, header_offset + 3, cells.len() as u16);
        page[header_offset + 7] = 0;
        let pointer_start = header_offset + 8;
        let mut content_start = 4096usize;
        for (index, (rowid, payload)) in cells.iter().enumerate() {
            let mut cell = encode_varint(payload.len() as u64);
            cell.extend(encode_varint(*rowid));
            cell.extend_from_slice(payload);
            content_start -= cell.len();
            page[content_start..content_start + cell.len()].copy_from_slice(&cell);
            put_be_u16(&mut page, pointer_start + index * 2, content_start as u16);
        }
        put_be_u16(&mut page, header_offset + 5, content_start as u16);
        page
    }

    pub(crate) fn write_minimal_sqlite_db(path: &std::path::Path) {
        let create_sql =
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT)";
        let schema_record = build_record(&[
            text_field("table"),
            text_field("notes"),
            text_field("notes"),
            int_field(2),
            text_field(create_sql),
        ]);
        let mut page1 = build_table_leaf_page(100, &[(1, schema_record)]);
        page1[..16].copy_from_slice(b"SQLite format 3\0");
        put_be_u16(&mut page1, 16, 4096);
        page1[18] = 1;
        page1[19] = 1;
        page1[20] = 0;
        page1[21] = 64;
        page1[22] = 32;
        page1[23] = 32;
        put_be_u32(&mut page1, 24, 1);
        put_be_u32(&mut page1, 28, 2);
        put_be_u32(&mut page1, 32, 0);
        put_be_u32(&mut page1, 36, 0);
        put_be_u32(&mut page1, 40, 1);
        put_be_u32(&mut page1, 44, 4);
        put_be_u32(&mut page1, 48, 0);
        put_be_u32(&mut page1, 52, 0);
        put_be_u32(&mut page1, 56, 1);
        put_be_u32(&mut page1, 60, 0);
        put_be_u32(&mut page1, 64, 0);
        put_be_u32(&mut page1, 68, 0);
        put_be_u32(&mut page1, 92, 1);
        put_be_u32(&mut page1, 96, 3_045_000);

        let rows = [
            (1u64, "alpha", "first alpha note"),
            (2, "beta", "second beta note"),
            (3, "gamma", "third gamma note"),
        ];
        let cells: Vec<(u64, Vec<u8>)> = rows
            .iter()
            .map(|(id, title, body)| {
                let record =
                    build_record(&[int_field(*id as u8), text_field(title), text_field(body)]);
                (*id, record)
            })
            .collect();
        let page2 = build_table_leaf_page(0, &cells);

        let mut database = Vec::with_capacity(8192);
        database.extend_from_slice(&page1);
        database.extend_from_slice(&page2);
        std::fs::write(path, database).unwrap();
    }

    #[test]
    fn session_jsonl_executes_core_commands_on_temp_sqlite_db() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_session_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);

        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut send = |request: Value| -> Value {
            let line = request.to_string();
            match process_session_line(&service, &open_options, false, &mut opened, &line) {
                Some(SessionLineOutcome::Response(response)) => response,
                Some(SessionLineOutcome::Quit(_)) => panic!("unexpected quit response"),
                None => panic!("unexpected empty response"),
            }
        };

        let open_response = send(serde_json::json!({
            "id": 1,
            "cmd": "open",
            "path": db_path.to_string_lossy(),
        }));
        assert_eq!(open_response["ok"], true);
        let source_id = open_response["result"]["id"]
            .as_str()
            .expect("open response should include source id")
            .to_string();

        let schema_response = send(serde_json::json!({
            "id": 2,
            "cmd": "schema",
            "source_id": source_id,
            "dataset": "notes",
        }));
        assert_eq!(schema_response["ok"], true);
        let field_names: Vec<&str> = schema_response["result"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|field| field["name"].as_str())
            .collect();
        assert_eq!(field_names, vec!["id", "title", "body"]);

        let rows_response = send(serde_json::json!({
            "id": 3,
            "cmd": "rows",
            "source_id": source_id,
            "dataset": "notes",
            "sort": ["title:desc"],
            "limit": 10,
        }));
        assert_eq!(rows_response["ok"], true);
        let rows = rows_response["result"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["values"][1]["value"], "gamma");
        assert_eq!(rows[2]["values"][1]["value"], "alpha");

        let filter_response = send(serde_json::json!({
            "id": 4,
            "cmd": "validate_filter",
            "source_id": source_id,
            "dataset": "notes",
            "expr": "title contains \"a\"",
        }));
        assert_eq!(filter_response["ok"], true);
        assert_eq!(filter_response["result"]["valid"], true);

        let strings_response = send(serde_json::json!({
            "id": 5,
            "cmd": "extract_strings",
            "source_id": source_id,
            "encoding": "utf-8",
            "min_len": 4,
            "max_results": 50,
        }));
        assert_eq!(strings_response["ok"], true);
        let extracted = strings_response["result"].as_array().unwrap();
        assert!(extracted
            .iter()
            .filter_map(|item| item["text"].as_str())
            .any(|text| text.contains("alpha")));

        let close_response = send(serde_json::json!({
            "id": 6,
            "cmd": "close",
            "source_id": source_id,
        }));
        assert_eq!(close_response["ok"], true);
        assert_eq!(close_response["result"]["closed"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn n20_export_waits_hash_and_session_exposes_info_and_wait_hash() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_n20_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);

        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };

        // CLI `export` command must wait for background hash readiness even
        // though the open call returns while hashing starts asynchronously.
        let info = open_source(&service, &db_path.to_string_lossy(), &open_options)
            .expect("open source for CLI export");
        let cli_export_path = dir.join("cli_export.csv");
        let output = run_command(
            &service,
            &info,
            &Command::Export {
                path: db_path.to_string_lossy().into_owned(),
                dataset: "notes".to_string(),
                out: cli_export_path.clone(),
                format: FormatArg::Csv,
                blob_mode: BlobModeArg::Hex,
                filter: None,
                sort: Vec::new(),
                tz_offset: DEFAULT_TZ_OFFSET_SECS,
                no_wait_hash: false,
                hash_timeout: Some(15),
                progress: false,
                force: false,
            },
            true,
        )
        .expect("CLI export must wait for hash readiness");
        match output {
            Output::Export(result) => assert_eq!(result.row_count, 3),
            _ => panic!("expected export output"),
        }
        assert!(cli_export_path.is_file());
        service.close(&info.id).expect("close CLI export source");

        // Session `info`, `wait_hash`, and `export` (default wait_hash=true).
        let mut opened = Vec::new();
        let mut send = |request: Value| -> Value {
            let line = request.to_string();
            match process_session_line(&service, &open_options, false, &mut opened, &line) {
                Some(SessionLineOutcome::Response(response)) => response,
                Some(SessionLineOutcome::Quit(_)) => panic!("unexpected quit response"),
                None => panic!("unexpected empty response"),
            }
        };
        let open_response = send(serde_json::json!({
            "id": 1,
            "cmd": "open",
            "path": db_path.to_string_lossy(),
        }));
        assert_eq!(open_response["ok"], true);
        let source_id = open_response["result"]["id"]
            .as_str()
            .expect("open response should include source id")
            .to_string();

        let info_response = send(serde_json::json!({
            "id": 2,
            "cmd": "info",
            "source_id": source_id,
            "wait_hash": true,
        }));
        assert_eq!(info_response["ok"], true, "info failed: {info_response}");
        assert_eq!(info_response["result"]["source_info"]["id"], source_id);
        assert!(
            info_response["result"]["hash_status"]["Ready"]["sha256"]
                .as_str()
                .is_some_and(|hash| hash.len() == 64),
            "info hash_status must be Ready after wait_hash: {info_response}"
        );

        let wait_hash_response = send(serde_json::json!({
            "id": 3,
            "cmd": "wait_hash",
            "source_id": source_id,
        }));
        assert_eq!(wait_hash_response["ok"], true);
        assert!(
            wait_hash_response["result"]["Ready"]["sha256"]
                .as_str()
                .is_some_and(|hash| hash.len() == 64),
            "wait_hash must return Ready HashState: {wait_hash_response}"
        );

        let session_export_path = dir.join("session_export.csv");
        let export_response = send(serde_json::json!({
            "id": 4,
            "cmd": "export",
            "source_id": source_id,
            "dataset": "notes",
            "out": session_export_path.to_string_lossy(),
            "format": "csv",
        }));
        assert_eq!(
            export_response["ok"], true,
            "session export failed: {export_response}"
        );
        assert_eq!(export_response["result"]["row_count"], 3);
        assert!(session_export_path.is_file());

        let close_response = send(serde_json::json!({
            "id": 5,
            "cmd": "close",
            "source_id": source_id,
        }));
        assert_eq!(close_response["ok"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn n30_export_cli_parses_hash_wait_flags() {
        let cli = Cli::try_parse_from([
            "futileviewer-cli",
            "--json",
            "export",
            "sample.db",
            "notes",
            "--out",
            "out.csv",
            "--no-wait-hash",
            "--hash-timeout",
            "15",
            "--progress",
        ])
        .expect("parse export flags");
        match cli.command {
            Command::Export {
                no_wait_hash,
                hash_timeout,
                progress,
                ..
            } => {
                assert!(no_wait_hash);
                assert_eq!(hash_timeout, Some(15));
                assert!(progress);
            }
            _ => panic!("expected Command::Export"),
        }
        assert!(is_hash_not_ready_error(&ServiceError::InvalidArgument(
            "SHA-256 哈希校验尚未完成，请等待校验完成后再导出".to_string()
        )));
        assert!(is_hash_not_ready_error(&ServiceError::Internal(
            "hash check failed".to_string()
        )));
        assert!(!is_hash_not_ready_error(&ServiceError::Io(
            "permission denied".to_string()
        )));

        // N-43: Ensure error hint appending never duplicates `invalid argument:` prefix.
        let wrapped = append_invalid_arg_hint(
            ServiceError::InvalidArgument("SHA-256 哈希校验尚未完成".to_string()),
            "re-run without --no-wait-hash",
        );
        let rendered = wrapped.to_string();
        assert_eq!(
            rendered.matches("invalid argument:").count(),
            1,
            "unexpected duplicate prefix in: {rendered}"
        );
    }

    #[test]
    fn glm20_cli_export_requires_force_to_overwrite_existing_output() {
        // CLI parsing: `--force` defaults to false and parses to true when set.
        let without_force = Cli::try_parse_from([
            "futileviewer-cli",
            "export",
            "sample.db",
            "notes",
            "--out",
            "out.csv",
        ])
        .expect("parse export without --force");
        assert!(matches!(
            without_force.command,
            Command::Export { force: false, .. }
        ));
        let with_force = Cli::try_parse_from([
            "futileviewer-cli",
            "export",
            "sample.db",
            "notes",
            "--out",
            "out.csv",
            "--force",
        ])
        .expect("parse export with --force");
        assert!(matches!(
            with_force.command,
            Command::Export { force: true, .. }
        ));

        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_glm20_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let exports_dir = dir.join("exports");
        std::fs::create_dir_all(&exports_dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let info = open_source(&service, &db_path.to_string_lossy(), &open_options)
            .expect("open source for export gate test");

        // GLM-21 helper sanity: evidence dir vs separate exports dir.
        assert!(is_output_in_evidence_dir(
            &dir.join("new_export.csv"),
            &info.path
        ));
        assert!(!is_output_in_evidence_dir(
            &exports_dir.join("new_export.csv"),
            &info.path
        ));

        let make_cmd = |out: PathBuf, force: bool| Command::Export {
            path: db_path.to_string_lossy().into_owned(),
            dataset: "notes".to_string(),
            out,
            format: FormatArg::Csv,
            blob_mode: BlobModeArg::Hex,
            filter: None,
            sort: Vec::new(),
            tz_offset: DEFAULT_TZ_OFFSET_SECS,
            no_wait_hash: false,
            hash_timeout: Some(15),
            progress: false,
            force,
        };

        let existing = exports_dir.join("existing.csv");
        std::fs::write(&existing, "keep-existing-content").unwrap();
        match run_command(&service, &info, &make_cmd(existing.clone(), false), true) {
            Err(ServiceError::PermissionDenied(message)) => {
                assert!(
                    message.contains("--force"),
                    "rejection should mention --force: {message}"
                );
            }
            Err(other) => panic!("expected PermissionDenied without --force, got {other:?}"),
            Ok(_) => panic!("expected existing export target to be rejected without --force"),
        }
        assert_eq!(
            std::fs::read_to_string(&existing).unwrap(),
            "keep-existing-content",
            "rejected export must not overwrite the existing target"
        );

        // Existing CSV sidecar `<out>.meta.json` alone also requires --force.
        let meta_only_out = exports_dir.join("meta_only.csv");
        std::fs::write(export_meta_path(&meta_only_out), "{}").unwrap();
        assert!(matches!(
            run_command(
                &service,
                &info,
                &make_cmd(meta_only_out.clone(), false),
                true
            ),
            Err(ServiceError::PermissionDenied(_))
        ));
        assert!(!meta_only_out.exists());

        // With --force, overwriting a normal non-evidence output succeeds.
        let overwritten = run_command(&service, &info, &make_cmd(existing.clone(), true), true)
            .expect("--force should allow overwriting regular export output");
        match overwritten {
            Output::Export(result) => assert_eq!(result.row_count, 3),
            _ => panic!("expected export output"),
        }
        assert_ne!(
            std::fs::read_to_string(&existing).unwrap(),
            "keep-existing-content"
        );

        service.close(&info.id).expect("close GLM-20 source");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn n45_session_fast_close_applies_to_quit_eof_and_default_close() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_n45_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let work_dir = dir.join("service");
        let service = CoreService::new(Some(work_dir.clone())).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };

        // 1) Explicit quit with fast_close=true closes remaining source via close_fast_on_exit
        let input_quit = format!(
            "{}\n{}\n",
            serde_json::json!({"id": 1, "cmd": "open", "path": db_path.to_string_lossy()}),
            serde_json::json!({"id": 2, "cmd": "quit"}),
        );
        let mut out_quit = Vec::new();
        run_jsonl_session_stream(
            &service,
            &open_options,
            true,
            input_quit.as_bytes(),
            &mut out_quit,
        )
        .unwrap();
        assert!(service.list_sources().unwrap().is_empty());
        let events = service.session_log(None).unwrap();
        assert!(
            events.iter().any(|ev| ev.kind == "close_fast_skip_rehash"),
            "expected close_fast_skip_rehash event on quit with fast_close=true, got: {events:?}"
        );

        // 2) EOF without quit with fast_close=true also uses fast close
        let service_eof = CoreService::new(Some(dir.join("service_eof"))).unwrap();
        let input_eof = format!(
            "{}\n",
            serde_json::json!({"id": 1, "cmd": "open", "path": db_path.to_string_lossy()}),
        );
        let mut out_eof = Vec::new();
        run_jsonl_session_stream(
            &service_eof,
            &open_options,
            true,
            input_eof.as_bytes(),
            &mut out_eof,
        )
        .unwrap();
        assert!(service_eof.list_sources().unwrap().is_empty());
        let events_eof = service_eof.session_log(None).unwrap();
        assert!(
            events_eof
                .iter()
                .any(|ev| ev.kind == "close_fast_skip_rehash"),
            "expected close_fast_skip_rehash event on EOF with fast_close=true, got: {events_eof:?}"
        );

        // 3) Default close inside session inherits global fast_close=true, explicit fast:false overrides
        let mut opened = Vec::new();
        let open_res = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({"id": 1, "cmd": "open", "path": db_path.to_string_lossy()})
                .to_string(),
        );
        let sid = match open_res {
            Some(SessionLineOutcome::Response(v)) => {
                v["result"]["id"].as_str().unwrap().to_string()
            }
            _ => panic!("expected open response"),
        };
        let close_default = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({"id": 2, "cmd": "close", "source_id": sid}).to_string(),
        );
        match close_default {
            Some(SessionLineOutcome::Response(v)) => {
                assert_eq!(v["ok"], true);
                assert_eq!(v["result"]["fast"], true);
            }
            _ => panic!("expected close response"),
        }
        let open_res2 = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({"id": 3, "cmd": "open", "path": db_path.to_string_lossy()})
                .to_string(),
        );
        let sid2 = match open_res2 {
            Some(SessionLineOutcome::Response(v)) => {
                v["result"]["id"].as_str().unwrap().to_string()
            }
            _ => panic!("expected open response"),
        };
        let close_override = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({"id": 4, "cmd": "close", "source_id": sid2, "fast": false})
                .to_string(),
        );
        match close_override {
            Some(SessionLineOutcome::Response(v)) => {
                assert_eq!(v["ok"], true);
                assert_eq!(v["result"]["fast"], false);
            }
            _ => panic!("expected close response"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn n46_session_rejects_invalid_filter_and_cursor_types() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_n46_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut send = |request: Value| -> Value {
            match process_session_line(
                &service,
                &open_options,
                true,
                &mut opened,
                &request.to_string(),
            ) {
                Some(SessionLineOutcome::Response(v)) => v,
                other => panic!(
                    "expected response, got {:?}",
                    other.as_ref().map(|_| "non-response")
                ),
            }
        };

        let open_resp = send(serde_json::json!({
            "id": 1,
            "cmd": "open",
            "path": db_path.to_string_lossy(),
        }));
        let sid = open_resp["result"]["id"].as_str().unwrap().to_string();

        // filter: 123 must fail
        let bad_filter_num = send(serde_json::json!({
            "id": 2,
            "cmd": "rows",
            "source_id": sid,
            "dataset": "notes",
            "filter": 123,
        }));
        assert_eq!(bad_filter_num["ok"], false);

        // filter array with non-string element must fail (no silent drop)
        let bad_filter_arr = send(serde_json::json!({
            "id": 3,
            "cmd": "rows",
            "source_id": sid,
            "dataset": "notes",
            "filter": ["id >= 1", 999],
        }));
        assert_eq!(bad_filter_arr["ok"], false);

        // filter: null is allowed (means unfiltered)
        let null_filter = send(serde_json::json!({
            "id": 4,
            "cmd": "rows",
            "source_id": sid,
            "dataset": "notes",
            "filter": Value::Null,
        }));
        assert_eq!(null_filter["ok"], true);

        // export with filter: 123 must fail and NOT create the output file
        let out_path = dir.join("should_not_exist.csv");
        let bad_export = send(serde_json::json!({
            "id": 5,
            "cmd": "export",
            "source_id": sid,
            "dataset": "notes",
            "out": out_path.to_string_lossy(),
            "filter": 123,
        }));
        assert_eq!(bad_export["ok"], false);
        assert!(
            !out_path.exists(),
            "export with invalid filter must not write output file"
        );

        // cursor: 123 / {} / [] / "" must fail; null is allowed
        for bad_cursor in [
            serde_json::json!(123),
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!(""),
        ] {
            let resp = send(serde_json::json!({
                "id": 6,
                "cmd": "rows",
                "source_id": sid,
                "dataset": "notes",
                "cursor": bad_cursor,
            }));
            assert_eq!(resp["ok"], false, "expected error for bad cursor");
        }
        let null_cursor = send(serde_json::json!({
            "id": 7,
            "cmd": "rows",
            "source_id": sid,
            "dataset": "notes",
            "cursor": Value::Null,
        }));
        assert_eq!(null_cursor["ok"], true);

        let _ = send(serde_json::json!({
            "id": 8,
            "cmd": "close",
            "source_id": sid,
            "fast": true,
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn n47_session_rejects_invalid_bool_string_u64_and_encodings_types() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_n47_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("case.txt");
        std::fs::write(&log_path, "alpha beta\nGamma Delta\nplain line\n").unwrap();
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut send = |request: Value| -> Value {
            match process_session_line(
                &service,
                &open_options,
                true,
                &mut opened,
                &request.to_string(),
            ) {
                Some(SessionLineOutcome::Response(v)) => v,
                other => panic!(
                    "expected response, got {:?}",
                    other.as_ref().map(|_| "non-response")
                ),
            }
        };

        // Invalid boolean on open must fail
        let bad_open = send(serde_json::json!({
            "id": 1,
            "cmd": "open",
            "path": log_path.to_string_lossy(),
            "zero_copy": "true",
        }));
        assert_eq!(bad_open["ok"], false);

        let open_resp = send(serde_json::json!({
            "id": 2,
            "cmd": "open",
            "path": log_path.to_string_lossy(),
        }));
        let sid = open_resp["result"]["id"].as_str().unwrap().to_string();

        // search_log invalid bools must fail instead of silently returning 0 hits
        for req in [
            serde_json::json!({"id": 3, "cmd": "search_log", "source_id": sid, "query": "ALPHA", "ignore_case": "true"}),
            serde_json::json!({"id": 4, "cmd": "search_log", "source_id": sid, "query": "ALPHA", "ignore_case": 1}),
            serde_json::json!({"id": 5, "cmd": "search_log", "source_id": sid, "query": "^Gamma", "is_regex": "true"}),
            serde_json::json!({"id": 6, "cmd": "search_log", "source_id": sid, "query": "alpha", "strip_ansi": "false"}),
        ] {
            let resp = send(req);
            assert_eq!(resp["ok"], false, "expected error for invalid bool: {resp}");
        }

        // Valid boolean still works and matches case-insensitively
        let ok_search = send(serde_json::json!({
            "id": 7,
            "cmd": "search_log",
            "source_id": sid,
            "query": "ALPHA",
            "ignore_case": true,
            "strip_ansi": Value::Null,
        }));
        assert_eq!(ok_search["ok"], true);
        assert_eq!(ok_search["result"]["total_matches"], 1);

        // read_log_window invalid strip_ansi / line_no
        assert_eq!(
            send(
                serde_json::json!({"id": 8, "cmd": "read_log_window", "source_id": sid, "offset": 0, "strip_ansi": "false"})
            )["ok"],
            false
        );
        assert_eq!(
            send(
                serde_json::json!({"id": 9, "cmd": "read_log_window", "source_id": sid, "offset": 0, "line_no": "1"})
            )["ok"],
            false
        );

        // extract_strings invalid encoding / start_offset
        assert_eq!(
            send(
                serde_json::json!({"id": 10, "cmd": "extract_strings", "source_id": sid, "target": "main", "encoding": 123})
            )["ok"],
            false
        );
        assert_eq!(
            send(
                serde_json::json!({"id": 11, "cmd": "extract_strings", "source_id": sid, "target": "main", "start_offset": "0"})
            )["ok"],
            false
        );

        // info / export invalid wait_hash / hash_timeout_secs
        assert_eq!(
            send(
                serde_json::json!({"id": 12, "cmd": "info", "source_id": sid, "wait_hash": "false"})
            )["ok"],
            false
        );
        assert_eq!(
            send(
                serde_json::json!({"id": 13, "cmd": "export", "source_id": sid, "dataset": "text:lines", "out": dir.join("nope.csv").to_string_lossy(), "wait_hash": "false"})
            )["ok"],
            false
        );
        assert_eq!(
            send(
                serde_json::json!({"id": 14, "cmd": "export", "source_id": sid, "dataset": "text:lines", "out": dir.join("nope2.csv").to_string_lossy(), "hash_timeout_secs": "5"})
            )["ok"],
            false
        );

        // encodings array with non-string element must fail (no silent filter_map drop)
        assert!(parse_encodings_value(&serde_json::json!(["utf-8", 123])).is_err());
        assert!(parse_encodings_value(&serde_json::json!(["utf-8", ""])).is_err());
        assert!(parse_encodings_value(&serde_json::json!([])).is_err());
        assert!(parse_encodings_value(&serde_json::json!(123)).is_err());
        assert_eq!(
            parse_encodings_value(&serde_json::json!(["utf-8", "utf-16le"])).unwrap(),
            vec!["utf-8", "utf-16le"]
        );

        // close with invalid fast keeps source open in `opened` and service
        assert_eq!(
            send(serde_json::json!({"id": 15, "cmd": "close", "source_id": sid, "fast": "yes"}))
                ["ok"],
            false
        );
        assert_eq!(service.list_sources().unwrap().len(), 1);

        let _ = send(serde_json::json!({"id": 16, "cmd": "close", "source_id": sid, "fast": true}));
        assert!(opened.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn n48_session_rejects_invalid_numeric_and_blob_id_types() {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_n48_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let mut send = |request: Value| -> Value {
            match process_session_line(
                &service,
                &open_options,
                true,
                &mut opened,
                &request.to_string(),
            ) {
                Some(SessionLineOutcome::Response(v)) => v,
                other => panic!(
                    "expected response, got {:?}",
                    other.as_ref().map(|_| "non-response")
                ),
            }
        };

        let open_resp = send(serde_json::json!({
            "id": 1,
            "cmd": "open",
            "path": db_path.to_string_lossy(),
        }));
        let sid = open_resp["result"]["id"].as_str().unwrap().to_string();

        // Invalid types across hex, locate_offset, locate_row, recover_deleted, decode_blob, sql, read_log_window
        for req in [
            serde_json::json!({"id": 2, "cmd": "hex", "source_id": sid, "offset": "5", "len": 4}),
            serde_json::json!({"id": 3, "cmd": "hex", "source_id": sid, "offset": 0, "len": "3"}),
            serde_json::json!({"id": 4, "cmd": "hex", "source_id": sid, "offset": -10, "len": 4}),
            serde_json::json!({"id": 5, "cmd": "locate_offset", "source_id": sid, "offset": "4096"}),
            serde_json::json!({"id": 6, "cmd": "locate_offset", "source_id": sid, "offset": -1}),
            serde_json::json!({"id": 7, "cmd": "locate_row", "source_id": sid, "dataset": 123, "rowid": 1}),
            serde_json::json!({"id": 8, "cmd": "locate_row", "source_id": sid, "dataset": "notes", "rowid": "1"}),
            serde_json::json!({"id": 9, "cmd": "recover_deleted", "source_id": sid, "max_results": "1"}),
            serde_json::json!({"id": 10, "cmd": "decode_blob", "source_id": sid, "blob_id": 123}),
            serde_json::json!({"id": 11, "cmd": "sql", "source_id": sid, "sql": 123}),
            serde_json::json!({"id": 12, "cmd": "read_log_window", "source_id": sid, "offset": "0"}),
        ] {
            let resp = send(req);
            assert_eq!(resp["ok"], false, "expected error for invalid arg: {resp}");
            assert!(
                resp["error"]
                    .as_str()
                    .is_some_and(|msg| msg.contains("invalid argument:")),
                "expected invalid argument error, got: {resp}"
            );
        }

        // search regex max_match_len strict check (top-level and mode scope)
        assert!(parse_session_search_mode(&serde_json::json!({
            "mode": "regex",
            "pattern": "abc",
            "max_match_len": "2"
        }))
        .is_err());
        assert!(parse_session_search_mode(&serde_json::json!({
            "mode": { "type": "regex", "pattern": "abc", "max_match_len": "2" }
        }))
        .is_err());
        assert!(parse_session_search_mode(&serde_json::json!({
            "mode": { "type": "regex", "pattern": "abc", "max_match_len": 16 }
        }))
        .is_ok());

        // Valid hex still reads the exact requested slice
        let hex_ok = send(serde_json::json!({
            "id": 13,
            "cmd": "hex",
            "source_id": sid,
            "offset": 0,
            "len": 6,
        }));
        assert_eq!(hex_ok["ok"], true);
        assert_eq!(hex_ok["result"]["len"], 6);
        assert_eq!(hex_ok["result"]["hex"], "53514c697465"); // "SQLite"

        // N-49: session_tree rejects non-string dataset while allowing missing/null fallback.
        for bad_tree in [
            serde_json::json!({"id": 15, "cmd": "tree", "source_id": sid, "dataset": 123}),
            serde_json::json!({"id": 16, "cmd": "tree", "source_id": sid, "dataset": ["x"]}),
        ] {
            let resp = send(bad_tree);
            assert_eq!(
                resp["ok"], false,
                "expected error for invalid tree dataset: {resp}"
            );
            assert!(
                resp["error"]
                    .as_str()
                    .is_some_and(|msg| msg.contains("invalid argument:")),
                "expected invalid argument error, got: {resp}"
            );
        }

        let _ = send(serde_json::json!({"id": 14, "cmd": "close", "source_id": sid, "fast": true}));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn new_temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "futileviewer_cli_{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ds24_session_decode_blob_descriptor_argument_validation() {
        assert!(parse_decode_blob_descriptor(
            &serde_json::json!({"descriptor_path": 123, "message": "pkg.Msg"})
        )
        .is_err());
        assert!(parse_decode_blob_descriptor(
            &serde_json::json!({"descriptor_path": "d.binpb", "message": []})
        )
        .is_err());
        assert!(parse_decode_blob_descriptor(
            &serde_json::json!({"descriptor_path": "", "message": "pkg.Msg"})
        )
        .is_err());
        assert!(
            parse_decode_blob_descriptor(&serde_json::json!({"descriptor_path": "d.binpb"}))
                .is_err()
        );
        assert!(parse_decode_blob_descriptor(&serde_json::json!({"message": "pkg.Msg"})).is_err());
        assert!(parse_decode_blob_descriptor(
            &serde_json::json!({"descriptor_path": "d.binpb", "message": "   "})
        )
        .is_err());
        assert_eq!(
            parse_decode_blob_descriptor(
                &serde_json::json!({"descriptor": "d.binpb", "message_name": "pkg.Msg"})
            )
            .unwrap(),
            Some(("d.binpb".to_string(), "pkg.Msg".to_string()))
        );
        assert_eq!(
            parse_decode_blob_descriptor(&serde_json::json!({})).unwrap(),
            None
        );

        // Session decode_blob must not silently ignore descriptor_path/message.
        let dir = new_temp_dir("ds24");
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let open_resp = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({"id": 1, "cmd": "open", "path": db_path.to_string_lossy()})
                .to_string(),
        );
        let sid = match open_resp {
            Some(SessionLineOutcome::Response(v)) => {
                v["result"]["id"].as_str().unwrap().to_string()
            }
            _ => panic!("expected open response"),
        };
        let bad_resp = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({
                "id": 2,
                "cmd": "decode_blob",
                "source_id": sid,
                "descriptor_path": 123,
                "message": "pkg.Msg"
            })
            .to_string(),
        );
        match bad_resp {
            Some(SessionLineOutcome::Response(v)) => {
                assert_eq!(v["ok"], false);
                assert!(v["error"]
                    .as_str()
                    .is_some_and(|msg| msg.contains("descriptor_path")));
            }
            _ => panic!("expected decode_blob response"),
        }
        for source in opened {
            let _ = service.close_fast_on_exit(&source);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds25_session_open_honors_global_sqlcipher_options() {
        let dir = new_temp_dir("ds25");
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let base = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };

        // Non-key SQLCipher options without a key must fail explicitly, not open plaintext.
        let mut preset_only = base.clone();
        preset_only.sqlcipher.preset = Some("sqlcipher4".to_string());
        let mut opened = Vec::new();
        let resp = process_session_line(
            &service,
            &preset_only,
            true,
            &mut opened,
            &serde_json::json!({"id": 1, "cmd": "open", "path": db_path.to_string_lossy()})
                .to_string(),
        );
        match resp {
            Some(SessionLineOutcome::Response(v)) => {
                assert_eq!(v["ok"], false);
                assert!(v["error"]
                    .as_str()
                    .is_some_and(|msg| msg.contains("--sqlcipher-key is required")));
            }
            _ => panic!("expected explicit sqlcipher option error"),
        }
        assert!(opened.is_empty());
        assert!(service.list_sources().unwrap().is_empty());

        // A configured key must route through SQLCipher open rather than plaintext.
        let mut with_key = base;
        with_key.sqlcipher.key = Some("secret".to_string());
        let mut opened = Vec::new();
        let resp = process_session_line(
            &service,
            &with_key,
            true,
            &mut opened,
            &serde_json::json!({"id": 2, "cmd": "open", "path": db_path.to_string_lossy()})
                .to_string(),
        );
        match resp {
            Some(SessionLineOutcome::Response(v)) => {
                assert_eq!(
                    v["ok"], false,
                    "plaintext DB must not open via SQLCipher path"
                );
            }
            _ => panic!("expected sqlcipher open failure"),
        }
        assert!(opened.is_empty());
        assert!(service.list_sources().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds26_session_recover_deleted_returns_full_report_with_query() {
        let dir = new_temp_dir("ds26");
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let open_resp = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({"id": 1, "cmd": "open", "path": db_path.to_string_lossy()})
                .to_string(),
        );
        let sid = match open_resp {
            Some(SessionLineOutcome::Response(v)) => {
                v["result"]["id"].as_str().unwrap().to_string()
            }
            _ => panic!("expected open response"),
        };
        let resp = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({
                "id": 2,
                "cmd": "recover_deleted",
                "source_id": sid,
                "max_pages": 8,
                "max_results": 10,
                "query": "alpha",
                "records": true
            })
            .to_string(),
        );
        match resp {
            Some(SessionLineOutcome::Response(v)) => {
                assert_eq!(v["ok"], true, "recover_deleted failed: {v}");
                let result = &v["result"];
                assert!(result["fragments"].is_array());
                assert!(result["records"].is_array());
                assert!(result["pages_scanned"].is_number());
                assert!(result["total_pages"].is_number());
                assert_eq!(result["source_id"], sid);
                assert_eq!(result["max_pages_budget"], 8);
                assert_eq!(
                    result["records_summary"]["record_count"],
                    result["records_count"]
                );
            }
            _ => panic!("expected recover_deleted response"),
        }
        let bad_query = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({
                "id": 3,
                "cmd": "recover_deleted",
                "source_id": sid,
                "query": 123
            })
            .to_string(),
        );
        match bad_query {
            Some(SessionLineOutcome::Response(v)) => assert_eq!(v["ok"], false),
            _ => panic!("expected recover_deleted error response"),
        }
        for source in opened {
            let _ = service.close_fast_on_exit(&source);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds28_close_failure_keeps_source_in_opened_for_exit_retry() {
        let dir = new_temp_dir("ds28");
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = vec![SourceId::new("missing-source")];
        let resp = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({
                "id": 1,
                "cmd": "close",
                "source_id": "missing-source",
                "fast": true
            })
            .to_string(),
        );
        match resp {
            Some(SessionLineOutcome::Response(v)) => assert_eq!(v["ok"], false),
            _ => panic!("expected close error response"),
        }
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].as_str(), "missing-source");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glm09_session_jsonl_bounds_lines_and_reports_invalid_utf8_or_io_errors() {
        let dir = new_temp_dir("glm09");
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };

        let mut utf8_out = Vec::new();
        let utf8_res = run_jsonl_session_stream_with_limit(
            &service,
            &open_options,
            true,
            1024,
            std::io::Cursor::new(vec![0xff, b'\n']),
            &mut utf8_out,
        );
        assert!(utf8_res.is_err());
        let utf8_lines: Vec<Value> = String::from_utf8(utf8_out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(utf8_lines.len(), 1);
        assert_eq!(utf8_lines[0]["ok"], false);
        assert!(utf8_lines[0]["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("invalid UTF-8")));

        let mut overlong_input = vec![b'x'; 64];
        overlong_input.push(b'\n');
        let mut overlong_out = Vec::new();
        let overlong_res = run_jsonl_session_stream_with_limit(
            &service,
            &open_options,
            true,
            16,
            std::io::Cursor::new(overlong_input),
            &mut overlong_out,
        );
        assert!(overlong_res.is_err());
        let overlong_lines: Vec<Value> = String::from_utf8(overlong_out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(overlong_lines.len(), 1);
        assert_eq!(overlong_lines[0]["ok"], false);
        assert!(overlong_lines[0]["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("exceeds maximum allowed size")));

        struct FailingReader;
        impl std::io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("boom"))
            }
        }
        impl BufRead for FailingReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                Err(std::io::Error::other("boom"))
            }
            fn consume(&mut self, _amt: usize) {}
        }
        let mut io_out = Vec::new();
        let io_res = run_jsonl_session_stream_with_limit(
            &service,
            &open_options,
            true,
            1024,
            FailingReader,
            &mut io_out,
        );
        assert!(io_res.is_err());
        let io_lines: Vec<Value> = String::from_utf8(io_out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(io_lines.len(), 1);
        assert_eq!(io_lines[0]["ok"], false);
        assert!(io_lines[0]["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("session input read error") && msg.contains("boom")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glm31_tz_offset_range_is_validated_for_cli_and_session() {
        assert_eq!(
            validate_tz_offset_secs(-86_400, "tz_offset").unwrap(),
            -86_400
        );
        assert_eq!(
            validate_tz_offset_secs(86_400, "tz_offset").unwrap(),
            86_400
        );
        assert!(validate_tz_offset_secs(86_401, "tz_offset").is_err());
        assert!(validate_tz_offset_secs(-86_401, "tz_offset").is_err());

        let dir = new_temp_dir("glm31");
        let db_path = dir.join("sample.sqlite");
        write_minimal_sqlite_db(&db_path);
        let service = CoreService::new(Some(dir.join("service"))).unwrap();
        let open_options = OpenCliOptions {
            zero_copy: false,
            copy_dir: None,
            auto_link_companions: true,
            sqlcipher: SqlCipherCliOptions::default(),
        };
        let mut opened = Vec::new();
        let open_resp = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({"id": 1, "cmd": "open", "path": db_path.to_string_lossy()})
                .to_string(),
        );
        let sid = match open_resp {
            Some(SessionLineOutcome::Response(v)) => {
                v["result"]["id"].as_str().unwrap().to_string()
            }
            _ => panic!("expected open response"),
        };
        let bad_rows = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({
                "id": 2,
                "cmd": "rows",
                "source_id": sid,
                "dataset": "notes",
                "tz_offset_secs": 86_401
            })
            .to_string(),
        );
        match bad_rows {
            Some(SessionLineOutcome::Response(v)) => {
                assert_eq!(v["ok"], false);
                assert!(v["error"]
                    .as_str()
                    .is_some_and(|msg| msg.contains("[-86400, 86400]")));
            }
            _ => panic!("expected tz_offset range error"),
        }
        let bound_rows = process_session_line(
            &service,
            &open_options,
            true,
            &mut opened,
            &serde_json::json!({
                "id": 3,
                "cmd": "rows",
                "source_id": sid,
                "dataset": "notes",
                "tz_offset_secs": -86_400
            })
            .to_string(),
        );
        match bound_rows {
            Some(SessionLineOutcome::Response(v)) => assert_eq!(v["ok"], true),
            _ => panic!("expected rows response"),
        }
        for source in opened {
            let _ = service.close_fast_on_exit(&source);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glm30_cli_encodings_and_strip_ansi_alias_validation() {
        assert!(parse_cli_encodings(" , , ").is_err());
        assert_eq!(
            parse_cli_encodings("utf-8, utf-16le").unwrap(),
            vec!["utf-8".to_string(), "utf-16le".to_string()]
        );
        assert!(Cli::try_parse_from([
            "futileviewer-cli",
            "search-log",
            "app.log",
            "--query",
            "x",
            "--strip-ansi",
            "--no-strip-ansi"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "futileviewer-cli",
            "read-log-window",
            "app.log",
            "--offset",
            "0",
            "--strip-ansi",
            "--no-strip-ansi"
        ])
        .is_err());
        assert_eq!(
            session_source_id(&serde_json::json!({"params": {"source_id": "s1"}})).as_str(),
            "s1"
        );
    }

    #[test]
    fn glm34_error_json_fallback_escapes_quotes_and_newlines() {
        let text = error_json_fallback(&ServiceError::Internal("bad \"quote\"\nline".to_string()));
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["kind"], "Internal");
        assert_eq!(parsed["message"], "internal error: bad \"quote\"\nline");
    }
}
