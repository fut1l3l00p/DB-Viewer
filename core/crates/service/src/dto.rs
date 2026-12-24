//! Serializable data transfer objects for the core service contract.
//!
//! Every DTO derives `Debug, Clone, Serialize, Deserialize, TS` so that the
//! same contract can be consumed by Tauri IPC, an optional HTTP adapter, the
//! CLI (`--json`), and generated TypeScript bindings.

use std::collections::BTreeMap;
use std::fmt;

use futileviewer_model::{FormatDetectionResult, ParserCapabilities};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS,
        )]
        #[serde(transparent)]
        #[ts(type = "string")]
        pub struct $name(pub String);

        impl $name {
            /// Construct an identifier from any string-like value.
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// Borrow the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_string())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

string_id!(
    /// Opaque identifier of an opened evidence source.
    SourceId
);
string_id!(
    /// Opaque identifier of a dataset inside a source.
    DatasetId
);
string_id!(
    /// Handle of a stored, cursor-based query result set.
    QueryId
);
string_id!(
    /// Handle of an asynchronous byte search job.
    SearchId
);
string_id!(
    /// Handle of a BLOB stored in the service's BLOB registry.
    BlobRefId
);

/// Capability flags reserved for future write support (§5.13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Capabilities {
    pub read_only: bool,
    pub can_write: bool,
    pub supports_wal_views: bool,
    pub supports_sqlcipher: bool,
}

/// How the evidence file is opened and isolated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum OpenMode {
    /// Copy the evidence (plus `-wal`, `-shm`, `-journal`) into a working
    /// copy directory, optionally overridden by the user.
    WorkingCopy { copy_dir: Option<String> },
    /// Open the original file directly with `immutable=1` (read-only media).
    ZeroCopyImmutable,
}

/// Which logical SQLite view is exposed for a source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum ViewMode {
    /// Main database plus WAL, using normal SQLite merge semantics.
    MainWithWal,
    /// Main database file only, without the WAL.
    MainOnly,
    /// Raw WAL frame listing (v0.2).
    WalFrames,
}

/// Asynchronous state of the original-evidence SHA-256 computation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub enum HashState {
    Pending,
    Computing { progress: f32 },
    Ready { sha256: String },
    Failed { error: String },
}

/// Metadata and state of an opened source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct SourceInfo {
    pub id: SourceId,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub mtime_unix_ms: Option<i64>,
    pub sha256: Option<String>,
    pub hash_state: HashState,
    pub format: String,
    pub view_mode: ViewMode,
    pub read_only: bool,
    pub working_copy_dir: Option<String>,
    pub capabilities: Capabilities,
    #[serde(default)]
    pub detection: Option<FormatDetectionResult>,
    #[serde(default)]
    pub parser_capabilities: Option<ParserCapabilities>,
    /// Companion files automatically linked alongside the main source (e.g. `-wal`, `-shm`, `-journal`).
    #[serde(default)]
    pub companions: Vec<String>,
    /// Size in bytes of the sibling `<original>-wal` (or copied `-wal`) file when non-empty.
    #[serde(default)]
    pub wal_size_bytes: Option<u64>,
    /// Full paths of known companion forensic databases found next to the opened evidence.
    #[serde(default)]
    pub sibling_dbs: Vec<String>,
}

/// Result of re-verifying the original evidence when closing or on demand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct VerifyReport {
    pub source_id: SourceId,
    pub ok: bool,
    pub recorded_sha256: Option<String>,
    pub current_sha256: Option<String>,
    pub hash_matches: Option<bool>,
    pub mtime_unchanged: bool,
    pub warnings: Vec<String>,
}

/// Kind of a browsable dataset inside a source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum DatasetKind {
    Table,
    View,
    WithoutRowidTable,
    PlistRoot,
    RawHex,
    ProfileDataset,
    PluginDataset,
}

/// Lightweight dataset descriptor returned by `list_datasets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DatasetSummary {
    pub id: DatasetId,
    pub source_id: SourceId,
    pub name: String,
    pub kind: DatasetKind,
    pub row_count_estimate: Option<u64>,
}

/// Optional semantic annotation attached to a field by a Profile or user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FieldSemantic {
    /// Semantic kind, for example `timestamp` or `translatable`.
    pub kind: String,
    /// Timestamp epoch name when `kind` is `timestamp`
    /// (for example `unix`, `unix_ms`, `cocoa`, `webkit`, `filetime`).
    pub epoch: Option<String>,
    /// Whether the field's text may be translated in the UI (v0.3+).
    pub translatable: bool,
}

/// Schema of a single field/column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FieldSchema {
    pub name: String,
    pub declared_type: String,
    pub storage_affinity: String,
    pub semantic: Option<FieldSemantic>,
    pub pushdown: bool,
}

/// Schema of a dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DatasetSchema {
    pub source_id: SourceId,
    pub dataset_id: DatasetId,
    pub fields: Vec<FieldSchema>,
    pub rowid_column: Option<String>,
    pub primary_key: Vec<String>,
}

/// A single cell value in typed form, tagged by SQLite storage class.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", content = "value")]
pub enum CellValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    BlobRef {
        id: BlobRefId,
        len: u64,
        preview_hex: String,
    },
}

/// One row of a table/view dataset. `values` aligns with `DatasetSchema.fields`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct RowData {
    pub rowid: Option<i64>,
    pub values: Vec<CellValue>,
}

/// Sort direction for a query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum SortDir {
    Asc,
    Desc,
}

/// One sort key in a query request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SortSpec {
    pub field: String,
    pub dir: SortDir,
}

/// Parameters for creating a stored, cursor-based query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct QueryRequest {
    pub source_id: SourceId,
    pub dataset_id: DatasetId,
    pub filter: Option<String>,
    pub sort: Vec<SortSpec>,
    pub page_size: Option<u32>,
    /// Display timezone offset in seconds used for timestamp literals.
    /// Defaults to UTC+8 (`28800`) when omitted.
    #[serde(default)]
    pub tz_offset_secs: Option<i32>,
}

/// A page of results plus an opaque continuation cursor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct PageResult<T> {
    pub rows: Vec<T>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub total_estimate: Option<u64>,
    /// Number of storage-type mismatches encountered while evaluating a
    /// streaming filter for this page. Always zero for pushdown queries.
    #[serde(default)]
    pub type_mismatch_count: u64,
}

/// Row count information; `exact` may be unavailable for large tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CountResult {
    pub exact: Option<u64>,
    pub estimate: u64,
    pub is_exact: bool,
}

/// A single diagnostic produced while parsing or validating a filter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FilterDiagnostic {
    pub message: String,
    pub span_start: usize,
    pub span_end: usize,
}

/// Result of validating a filter expression against a dataset schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FilterValidation {
    pub valid: bool,
    pub pushdown_supported: bool,
    pub diagnostics: Vec<FilterDiagnostic>,
}

/// Raw byte target for `raw_size` / `raw_read` / `byte_search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum RawTarget {
    SourceMain(SourceId),
    SourceWal(SourceId),
    Blob(BlobRefId),
}

/// Byte search mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum ByteSearchMode {
    Text {
        pattern: String,
        encodings: Vec<String>,
        ascii_case_insensitive: bool,
    },
    HexPattern {
        pattern: String,
    },
    ByteRegex {
        pattern: String,
        max_match_len: usize,
    },
}

/// One byte-search hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ByteSearchHit {
    pub offset: u64,
    pub len: usize,
    pub encoding: Option<String>,
    pub preview_hex: String,
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_frame: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_number: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_name: Option<String>,
}

/// Export file format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum ExportFormat {
    Csv,
    JsonLines,
}

/// How BLOB cells are serialized during export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum BlobExportMode {
    Hex,
    Base64,
    Skip,
}

/// Options for `Service::export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ExportOptions {
    pub output_path: Option<String>,
    pub include_metadata_header: bool,
    pub include_decoded_timestamps: bool,
    pub timezone: String,
    pub blob_mode: BlobExportMode,
    pub limit: Option<u64>,
}

/// Result of a completed export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ExportResult {
    pub path: String,
    pub format: ExportFormat,
    pub row_count: u64,
    pub bytes_written: u64,
    pub sha256: Option<String>,
    pub meta_path: Option<String>,
}

/// One append-only session log event (with optional v0.3 SHA-256 hash-chain fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SessionEvent {
    pub ts_utc: String,
    pub source_id: Option<SourceId>,
    pub kind: String,
    pub meta: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_sha256: Option<String>,
}

/// Reserved v0.2 DTO: offset-to-page/table/row lookup result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct LocateResult {
    pub offset: u64,
    pub page: u64,
    pub page_size: u32,
    pub kind: String,
    pub table: Option<String>,
    pub rowid: Option<i64>,
    pub region: Option<RegionSpan>,
    pub description: Option<String>,
}

/// Reserved v0.2 DTO: a classified byte range (for Hex view colouring).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RegionSpan {
    pub kind: String,
    pub offset: u64,
    pub len: u64,
    pub label: Option<String>,
}

/// A node in a hierarchical tree view (for example a plist document).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TreeNode {
    pub key: String,
    pub value_type: String,
    pub display_value: String,
    pub raw_value: Option<String>,
    pub children: Vec<TreeNode>,
}

/// Reserved v0.2 DTO: a node in a BLOB decode chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DecodeNode {
    pub kind: String,
    pub label: String,
    pub offset: u64,
    pub len: u64,
    pub preview: Option<String>,
    pub value: Option<String>,
    pub children: Vec<DecodeNode>,
}

/// Parameters for opening an encrypted SQLCipher database read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SqlCipherParams {
    pub key: String,
    #[serde(default)]
    pub key_is_raw_hex: bool,
    pub cipher_compatibility: Option<u8>,
    pub cipher_page_size: Option<u32>,
    pub kdf_iter: Option<u32>,
    pub hmac_algorithm: Option<String>,
    pub kdf_algorithm: Option<String>,
}

/// Result of executing a read-only SQL query in the SQL console.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct SqlQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<RowData>,
    pub truncated: bool,
    pub elapsed_ms: u64,
}

/// One line-level match from a streaming text/log search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct LogSearchMatch {
    pub line_no: u64,
    pub byte_offset: u64,
    pub preview: String,
}

/// Result of streaming a text/log file for matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct LogSearchResult {
    pub total_matches: u64,
    pub lines_scanned: u64,
    pub truncated: bool,
    /// Number of lines that exceeded the bounded per-line scan limit and were
    /// scanned in overlapping chunks.
    #[serde(default)]
    pub truncated_lines: u64,
    pub matches: Vec<LogSearchMatch>,
}

/// One printable string run extracted from raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ExtractedString {
    pub offset: u64,
    pub len: usize,
    pub encoding: String,
    pub text: String,
    /// True when the run exceeded the display character cap and `text` was truncated.
    #[serde(default)]
    pub truncated: bool,
}
