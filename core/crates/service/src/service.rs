//! The single stable service contract (v2.1 §8.1).

use crate::dto::{
    ByteSearchHit, ByteSearchMode, CountResult, DatasetId, DatasetSchema, DatasetSummary,
    ExportFormat, ExportOptions, ExportResult, FieldSchema, FilterValidation, HashState, OpenMode,
    PageResult, QueryId, QueryRequest, RawTarget, RowData, SearchId, SessionEvent, SourceId,
    SourceInfo, TreeNode, VerifyReport, ViewMode,
};
use crate::error::ServiceError;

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
}
