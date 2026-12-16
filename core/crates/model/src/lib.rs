//! Unified forensic data model, parser capability declarations, format
//! metadata, and low-level page/block access traits.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Byte range in an evidence file (offset + length).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ByteSpan {
    pub offset: u64,
    pub len: u64,
}

/// Lifecycle state of a forensic record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum DeletedStatus {
    Live,
    Deleted,
    Unallocated,
    WalOldFrame,
}

/// Confidence level of a format detection or heuristic match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS)]
pub enum Confidence {
    Low,
    Medium,
    High,
    Certain,
}

/// Hint returned when a file appears to be encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct EncryptionHint {
    pub scheme: String,
    pub message: String,
    pub requires_key: bool,
}

/// Human- and machine-readable metadata for a detected file format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FormatMetadata {
    pub format_id: String,
    pub display_name: String,
    pub platforms: Vec<String>,
    pub forensic_notes: String,
    pub spec_url: Option<String>,
}

/// Result of running the three-stage format detection pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FormatDetectionResult {
    pub format_id: String,
    pub confidence: Confidence,
    pub encryption: Option<EncryptionHint>,
    pub metadata: FormatMetadata,
}

/// Honest capability matrix declared by each format parser.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ParserCapabilities {
    pub supports_tables: bool,
    pub supports_tree: bool,
    pub supports_kv: bool,
    pub supports_sql_query: bool,
    pub supports_page_access: bool,
    pub supports_deleted_recovery: bool,
    pub supports_wal: bool,
    pub supports_encryption: bool,
    pub supports_timestamp_hints: bool,
}

/// A candidate timestamp interpretation produced by the shared timestamp engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct TimestampCandidate {
    pub epoch: String,
    pub label_zh: String,
    pub display_utc: String,
    pub display_local: String,
    #[ts(type = "string")]
    pub unix_ns: i128,
    pub confidence: f32,
}

/// Typed value inside a unified forensic `Record`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", content = "value")]
pub enum RecordValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    BlobRef {
        id: String,
        len: u64,
        preview_hex: String,
    },
}

/// Unified forensic entity shared by cross-format export, streaming filters,
/// and plugin timeline/correlation extensions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct Record {
    pub source_file: String,
    pub format: String,
    pub container: String,
    pub key: Option<String>,
    pub values: IndexMap<String, RecordValue>,
    pub timestamps: Vec<TimestampCandidate>,
    pub deleted_flag: DeletedStatus,
    pub raw_offset: Option<ByteSpan>,
}

/// Summary of a single page/block in a low-level page-accessible file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PageSummary {
    pub page_number: u32,
    pub offset: u64,
    pub len: u32,
    pub page_kind: String,
    pub cell_count: Option<u32>,
    pub freebytes: Option<u32>,
    pub label: Option<String>,
}

/// Raw bytes + parsed header summary of a single page/block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PageData {
    pub summary: PageSummary,
    pub raw_bytes: Vec<u8>,
}

/// Low-level page/block inspection interface exposed by forensic-grade parsers.
pub trait PageAccess: Send + Sync {
    fn page_size(&self) -> u32;
    fn page_count(&self) -> u64;
    fn list_pages(&self, start_page: u32, limit: u32) -> Result<Vec<PageSummary>, String>;
    fn read_page(&self, page_number: u32) -> Result<PageData, String>;
}

/// Common trait implemented by built-in and plugin format parsers.
pub trait FormatParser: Send + Sync {
    fn format_id(&self) -> &'static str;
    fn capabilities(&self) -> ParserCapabilities;
    fn page_access(&self) -> Option<&dyn PageAccess> {
        None
    }
}
