//! Thin Tauri 2 IPC adapter over the stable `forensic-db-service` contract.
//!
//! No SQL construction, format parsing or evidence handling logic lives here:
//! every command forwards directly to `CoreService`.

use std::sync::Arc;

use forensic_db_core::CoreService;
use forensic_db_filter::timestamp::{decode_timestamp, guess_candidate_epochs};
use forensic_db_filter::TimestampEpoch;
use forensic_db_service::{
    ByteSearchHit, ByteSearchMode, CellValue, CountResult, DatasetId, DatasetSchema,
    DatasetSummary, ExportFormat, ExportOptions, ExportResult, FilterValidation, HashState,
    OpenMode, PageResult, QueryId, QueryRequest, RawTarget, RowData, SearchId, Service,
    SessionEvent, SourceId, SourceInfo, TreeNode, VerifyReport, ViewMode,
};
use serde::Serialize;
use tauri::ipc::Response;
use tauri::{Manager, State};

type SharedService<'a> = State<'a, Arc<CoreService>>;

#[derive(Debug, Clone, Serialize)]
struct TimestampCandidateDto {
    epoch: String,
    unix_ms: i64,
    formatted: String,
}

#[tauri::command(rename_all = "snake_case")]
fn open_source(
    state: SharedService<'_>,
    path: String,
    zero_copy: bool,
    copy_dir: Option<String>,
) -> Result<SourceInfo, String> {
    let mode = if zero_copy {
        OpenMode::ZeroCopyImmutable
    } else {
        OpenMode::WorkingCopy { copy_dir }
    };
    state.open(&path, mode).map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn close_source(state: SharedService<'_>, source_id: String) -> Result<VerifyReport, String> {
    let id = SourceId::new(source_id);
    let report = state.verify(&id).map_err(|error| error.to_string())?;
    state.close(&id).map_err(|error| error.to_string())?;
    Ok(report)
}

#[tauri::command(rename_all = "snake_case")]
fn verify_source(state: SharedService<'_>, source_id: String) -> Result<VerifyReport, String> {
    state
        .verify(&SourceId::new(source_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn hash_status(state: SharedService<'_>, source_id: String) -> Result<HashState, String> {
    state
        .hash_status(&SourceId::new(source_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn list_sources(state: SharedService<'_>) -> Result<Vec<SourceInfo>, String> {
    state.list_sources().map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn list_datasets(
    state: SharedService<'_>,
    source_id: String,
) -> Result<Vec<DatasetSummary>, String> {
    state
        .list_datasets(&SourceId::new(source_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn get_schema(
    state: SharedService<'_>,
    source_id: String,
    dataset_id: String,
) -> Result<DatasetSchema, String> {
    state
        .schema(&SourceId::new(source_id), &DatasetId::new(dataset_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn get_tree(
    state: SharedService<'_>,
    source_id: String,
    dataset_id: String,
) -> Result<TreeNode, String> {
    state
        .get_tree(&SourceId::new(source_id), &DatasetId::new(dataset_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn set_view_mode(
    state: SharedService<'_>,
    source_id: String,
    mode: ViewMode,
) -> Result<SourceInfo, String> {
    state
        .set_view_mode(&SourceId::new(source_id), mode)
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn query_page(
    state: SharedService<'_>,
    source_id: String,
    dataset_id: String,
    cursor: Option<String>,
    limit: u32,
    filter: Option<String>,
    tz_offset_secs: Option<i32>,
) -> Result<PageResult<RowData>, String> {
    let query_id = state
        .query(QueryRequest {
            source_id: SourceId::new(source_id),
            dataset_id: DatasetId::new(dataset_id),
            filter,
            sort: Vec::new(),
            page_size: Some(limit),
            tz_offset_secs,
        })
        .map_err(|error| error.to_string())?;
    state
        .fetch(&query_id, cursor, limit)
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn count_dataset(
    state: SharedService<'_>,
    source_id: String,
    dataset_id: String,
    filter: Option<String>,
    tz_offset_secs: Option<i32>,
) -> Result<CountResult, String> {
    let query_id = state
        .query(QueryRequest {
            source_id: SourceId::new(source_id),
            dataset_id: DatasetId::new(dataset_id),
            filter,
            sort: Vec::new(),
            page_size: None,
            tz_offset_secs,
        })
        .map_err(|error| error.to_string())?;
    state
        .count(&query_id)
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn validate_filter(
    state: SharedService<'_>,
    expr: String,
    source_id: String,
    dataset_id: String,
) -> Result<FilterValidation, String> {
    state
        .validate_filter(&expr, &SourceId::new(source_id), &DatasetId::new(dataset_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn cancel_query(state: SharedService<'_>, query_id: String) -> Result<(), String> {
    state
        .cancel_query(&QueryId::new(query_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn decode_timestamp_candidates(
    value: CellValue,
    tz_offset_secs: i32,
) -> Result<Vec<TimestampCandidateDto>, String> {
    Ok(guess_candidate_epochs(&value, tz_offset_secs)
        .into_iter()
        .map(|candidate| TimestampCandidateDto {
            epoch: candidate.epoch.canonical_name().to_string(),
            unix_ms: candidate.utc_ms,
            formatted: candidate.iso8601,
        })
        .collect())
}

#[tauri::command(rename_all = "snake_case")]
fn decode_timestamp_value(
    value: CellValue,
    epoch: String,
    tz_offset_secs: i32,
) -> Result<Option<String>, String> {
    let parsed_epoch = TimestampEpoch::from_name(&epoch)
        .ok_or_else(|| format!("unknown timestamp epoch '{epoch}'"))?;
    Ok(decode_timestamp(&value, parsed_epoch, tz_offset_secs).map(|decoded| decoded.iso8601))
}

#[tauri::command(rename_all = "snake_case")]
fn raw_size(state: SharedService<'_>, target: RawTarget) -> Result<u64, String> {
    state.raw_size(&target).map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn raw_read_binary(
    state: SharedService<'_>,
    target: RawTarget,
    offset: u64,
    len: usize,
) -> Result<Response, String> {
    let bytes = state
        .raw_read(&target, offset, len)
        .map_err(|error| error.to_string())?;
    Ok(Response::new(bytes))
}

#[tauri::command(rename_all = "snake_case")]
fn get_session_log(
    state: SharedService<'_>,
    source_id: Option<String>,
) -> Result<Vec<SessionEvent>, String> {
    let id = source_id.map(SourceId::new);
    state
        .session_log(id.as_ref())
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn byte_search(
    state: SharedService<'_>,
    target: RawTarget,
    mode: ByteSearchMode,
) -> Result<String, String> {
    state
        .byte_search(&target, mode)
        .map(|search_id| search_id.to_string())
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn search_hits(
    state: SharedService<'_>,
    search_id: String,
    page: u32,
    page_size: u32,
) -> Result<PageResult<ByteSearchHit>, String> {
    state
        .search_hits(&SearchId::new(search_id), page, page_size)
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn cancel_search(state: SharedService<'_>, search_id: String) -> Result<(), String> {
    state
        .cancel_search(&SearchId::new(search_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
fn export_dataset(
    state: SharedService<'_>,
    source_id: String,
    dataset_id: String,
    filter: Option<String>,
    tz_offset_secs: Option<i32>,
    format: ExportFormat,
    options: ExportOptions,
) -> Result<ExportResult, String> {
    let query_id = state
        .query(QueryRequest {
            source_id: SourceId::new(source_id),
            dataset_id: DatasetId::new(dataset_id),
            filter,
            sort: Vec::new(),
            page_size: None,
            tz_offset_secs,
        })
        .map_err(|error| error.to_string())?;
    state
        .export(&query_id, format, options)
        .map_err(|error| error.to_string())
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let service = CoreService::new(None)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            app.manage(Arc::new(service));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            open_source,
            close_source,
            verify_source,
            hash_status,
            list_sources,
            list_datasets,
            get_schema,
            get_tree,
            set_view_mode,
            query_page,
            count_dataset,
            validate_filter,
            cancel_query,
            decode_timestamp_candidates,
            decode_timestamp_value,
            raw_size,
            raw_read_binary,
            get_session_log,
            byte_search,
            search_hits,
            cancel_search,
            export_dataset
        ])
        .run(tauri::generate_context!())
        .expect("error while running ForensicDB Viewer");
}
