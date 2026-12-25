//! The single stable service contract (v2.1 §8.1).

use crate::dto::{
    ByteSearchHit, ByteSearchMode, CellValue, CountResult, DatasetId, DatasetSchema,
    DatasetSummary, DecodeNode, ExportFormat, ExportOptions, ExportResult, FieldSchema,
    FilterValidation, HashState, LocateResult, OpenMode, PageResult, QueryId, QueryRequest,
    RawTarget, RowData, SearchId, SessionEvent, SourceId, SourceInfo, SqlCipherParams,
    SqlQueryResult, TreeNode, VerifyReport, ViewMode,
};
use crate::error::ServiceError;
use futileviewer_model::{PageData, PageSummary, TimestampCandidate};
use futileviewer_timestamp::EpochInfo;

pub type TombstoneLiveRow = (Option<String>, Option<Vec<(String, String)>>);

/// Core service contract shared by Tauri IPC, the optional HTTP adapter and CLI.
///
/// Implementations must never open or mutate original evidence directly except
/// in explicitly requested `OpenMode::ZeroCopyImmutable` read-only mode.
pub trait Service {
    // ---- Evidence ----
    fn open(&self, path: &str, mode: OpenMode) -> Result<SourceInfo, ServiceError>;
    fn close(&self, source_id: &SourceId) -> Result<(), ServiceError>;
    fn verify(&self, source_id: &SourceId) -> Result<VerifyReport, ServiceError>;
    fn hash_status(&self, source_id: &SourceId) -> Result<HashState, ServiceError>;

    // ---- Workspace ----
    fn list_sources(&self) -> Result<Vec<SourceInfo>, ServiceError>;
    fn list_datasets(&self, source_id: &SourceId) -> Result<Vec<DatasetSummary>, ServiceError>;
    fn schema(
        &self,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<DatasetSchema, ServiceError>;
    fn get_tree(
        &self,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<TreeNode, ServiceError>;
    fn set_view_mode(
        &self,
        source_id: &SourceId,
        mode: ViewMode,
    ) -> Result<SourceInfo, ServiceError>;

    // ---- Query ----
    fn query(&self, request: QueryRequest) -> Result<QueryId, ServiceError>;
    fn fetch(
        &self,
        query_id: &QueryId,
        cursor: Option<String>,
        n: u32,
    ) -> Result<PageResult<RowData>, ServiceError>;
    fn count(&self, query_id: &QueryId) -> Result<CountResult, ServiceError>;
    fn cancel_query(&self, query_id: &QueryId) -> Result<(), ServiceError>;

    // ---- Filter ----
    fn validate_filter(
        &self,
        expr: &str,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<FilterValidation, ServiceError>;
    fn filter_fields(
        &self,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<Vec<FieldSchema>, ServiceError>;

    // ---- Raw ----
    fn raw_size(&self, target: &RawTarget) -> Result<u64, ServiceError>;
    fn raw_read(
        &self,
        target: &RawTarget,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, ServiceError>;

    // ---- Search ----
    fn byte_search(
        &self,
        target: &RawTarget,
        mode: ByteSearchMode,
    ) -> Result<SearchId, ServiceError>;
    fn search_hits(
        &self,
        search_id: &SearchId,
        page: u32,
        page_size: u32,
    ) -> Result<PageResult<ByteSearchHit>, ServiceError>;
    fn cancel_search(&self, search_id: &SearchId) -> Result<(), ServiceError>;

    // ---- Export ----
    fn export(
        &self,
        query_id: &QueryId,
        format: ExportFormat,
        options: ExportOptions,
    ) -> Result<ExportResult, ServiceError>;

    // ---- Session ----
    fn session_log(&self, source_id: Option<&SourceId>) -> Result<Vec<SessionEvent>, ServiceError>;

    // ---- Low-level Page Access (v0.2) ----
    fn list_pages(
        &self,
        _source_id: &SourceId,
        _start_page: u32,
        _limit: u32,
    ) -> Result<Vec<PageSummary>, ServiceError> {
        Err(ServiceError::Unsupported(
            "this format does not expose page-level access".to_string(),
        ))
    }

    fn read_page(
        &self,
        _source_id: &SourceId,
        _page_number: u32,
    ) -> Result<PageData, ServiceError> {
        Err(ServiceError::Unsupported(
            "this format does not expose page-level access".to_string(),
        ))
    }

    // ---- Phase 2: Read-Only SQL Console, SQLCipher, Offset Locate, BLOB Chain ----
    fn open_sqlcipher(
        &self,
        _path: &str,
        _mode: OpenMode,
        _params: SqlCipherParams,
    ) -> Result<SourceInfo, ServiceError> {
        Err(ServiceError::Unsupported(
            "SQLCipher opening is not enabled in this build".to_string(),
        ))
    }

    fn execute_sql(
        &self,
        _source_id: &SourceId,
        _sql: &str,
        _limit: u32,
    ) -> Result<SqlQueryResult, ServiceError> {
        Err(ServiceError::Unsupported(
            "read-only SQL console is only supported for SQLite sources".to_string(),
        ))
    }

    /// Resolve a CoreData entity table name from `Z_PRIMARYKEY` and, when the
    /// table still exists, fetch the live row identified by `Z_PK` as up to 24
    /// non-null `(column, short value)` pairs.
    fn lookup_tombstone_live_row(
        &self,
        _source_id: &SourceId,
        _entity_id: Option<i64>,
        _entity_pk: i64,
        _resolved_table: Option<&str>,
    ) -> Result<TombstoneLiveRow, ServiceError> {
        Err(ServiceError::Unsupported(
            "tombstone live row lookup not supported".to_string(),
        ))
    }

    fn locate_offset(
        &self,
        _source_id: &SourceId,
        _offset: u64,
    ) -> Result<LocateResult, ServiceError> {
        Err(ServiceError::Unsupported(
            "offset-to-page/table lookup is only supported for SQLite sources".to_string(),
        ))
    }

    fn decode_blob(
        &self,
        _target: &RawTarget,
        _max_depth: u32,
    ) -> Result<Vec<DecodeNode>, ServiceError> {
        Err(ServiceError::Unsupported(
            "BLOB decode chain is not available for this target".to_string(),
        ))
    }

    // ---- Shared Timestamp Interpreter (v0.2) ----
    fn timestamp_epochs(&self) -> Vec<EpochInfo> {
        futileviewer_timestamp::TimestampEpoch::catalog()
    }

    fn interpret_timestamp(
        &self,
        raw: &CellValue,
        field_hint: Option<&str>,
        format_hint: Option<&str>,
        manual_epoch: Option<&str>,
        tz_offset_secs: i32,
    ) -> Vec<TimestampCandidate> {
        if let Some(epoch_name) = manual_epoch {
            if let Some(epoch) = futileviewer_timestamp::TimestampEpoch::from_name(epoch_name) {
                let decoded = match raw {
                    CellValue::Int(v) => {
                        futileviewer_timestamp::decode_i64(*v, epoch, tz_offset_secs)
                    }
                    CellValue::Float(v) => {
                        futileviewer_timestamp::decode_f64(*v, epoch, tz_offset_secs)
                    }
                    CellValue::Text(s) => s
                        .trim()
                        .parse::<i64>()
                        .ok()
                        .and_then(|v| futileviewer_timestamp::decode_i64(v, epoch, tz_offset_secs))
                        .or_else(|| {
                            s.trim().parse::<f64>().ok().and_then(|v| {
                                futileviewer_timestamp::decode_f64(v, epoch, tz_offset_secs)
                            })
                        }),
                    _ => None,
                };
                return decoded
                    .map(|d| {
                        vec![TimestampCandidate {
                            epoch: epoch.canonical_name().to_string(),
                            label_zh: epoch.label_zh().to_string(),
                            display_utc: d.iso8601_utc,
                            display_local: d.iso8601,
                            unix_ns: d.utc_nanos,
                            confidence: 1.0,
                        }]
                    })
                    .unwrap_or_default();
            }
        }
        match raw {
            CellValue::Int(v) => {
                futileviewer_timestamp::interpret_i64(*v, field_hint, format_hint, tz_offset_secs)
            }
            CellValue::Float(v) => {
                futileviewer_timestamp::interpret_f64(*v, field_hint, format_hint, tz_offset_secs)
            }
            CellValue::Text(s) => {
                if let Some(cand) = futileviewer_timestamp::decode_uuid_timestamp(s, tz_offset_secs)
                {
                    return vec![cand];
                }
                if let Ok(v) = s.trim().parse::<i64>() {
                    return futileviewer_timestamp::interpret_i64(
                        v,
                        field_hint,
                        format_hint,
                        tz_offset_secs,
                    );
                }
                if let Ok(v) = s.trim().parse::<f64>() {
                    return futileviewer_timestamp::interpret_f64(
                        v,
                        field_hint,
                        format_hint,
                        tz_offset_secs,
                    );
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }
}
