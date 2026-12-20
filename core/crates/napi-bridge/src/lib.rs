//! Native Node.js / Electron bridge powered by `napi-rs`.
//!
//! All blocking Rust Core operations run on `tokio::task::spawn_blocking` so
//! Electron's main process event loop is never blocked. Binary slices are
//! returned directly as Node `Buffer` instances with zero base64 overhead.

use std::path::PathBuf;
use std::sync::Arc;

use forensic_db_core::CoreService;
use forensic_db_plugin_host::TranslateRequest;
use forensic_db_service::{
    ByteSearchMode, CellValue, DatasetId, ExportFormat, ExportOptions, OpenMode, QueryId,
    QueryRequest, RawTarget, SearchId, Service, ServiceError, SortSpec, SourceId, SqlCipherParams,
    ViewMode,
};
use napi::bindgen_prelude::{Buffer, Error as NapiError, Result as NapiResult, Status};
use napi_derive::napi;
use serde::Serialize;
use serde_json::Value;

fn map_err(err: ServiceError) -> NapiError {
    NapiError::new(Status::GenericFailure, err.to_string())
}

fn to_value<T: Serialize>(value: T) -> NapiResult<Value> {
    serde_json::to_value(value)
        .map_err(|e| NapiError::new(Status::GenericFailure, format!("serialization error: {e}")))
}

fn from_value<T: serde::de::DeserializeOwned>(value: Value) -> NapiResult<T> {
    serde_json::from_value(value)
        .map_err(|e| NapiError::new(Status::InvalidArg, format!("invalid argument: {e}")))
}

async fn run_blocking<F, T>(f: F) -> NapiResult<T>
where
    F: FnOnce() -> NapiResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| NapiError::new(Status::GenericFailure, format!("worker join error: {e}")))?
}

#[napi(object)]
pub struct NativePageData {
    pub summary: Value,
    pub raw_bytes: Buffer,
}

#[napi]
pub struct NativeViewerService {
    inner: Arc<CoreService>,
}

#[napi]
impl NativeViewerService {
    #[napi(constructor)]
    pub fn new(sidecar_root: Option<String>) -> Self {
        let root = sidecar_root.map(PathBuf::from);
        let core = CoreService::new(root).expect("failed to initialize CoreService");
        Self {
            inner: Arc::new(core),
        }
    }

    #[napi]
    pub async fn open_source(
        &self,
        path: String,
        zero_copy: bool,
        copy_dir: Option<String>,
        auto_link_companions: Option<bool>,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let mode = if zero_copy {
                OpenMode::ZeroCopyImmutable
            } else {
                OpenMode::WorkingCopy { copy_dir }
            };
            let info = core
                .open_with_options(&path, mode, auto_link_companions.unwrap_or(true))
                .map_err(map_err)?;
            to_value(info)
        })
        .await
    }

    #[napi]
    pub async fn close_source(&self, source_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let id = SourceId::new(source_id);
            let report = core.close_with_report(&id).map_err(map_err)?;
            to_value(report)
        })
        .await
    }

    #[napi]
    pub async fn verify_source(&self, source_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let report = core.verify(&SourceId::new(source_id)).map_err(map_err)?;
            to_value(report)
        })
        .await
    }

    #[napi]
    pub async fn hash_status(&self, source_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let state = core
                .hash_status(&SourceId::new(source_id))
                .map_err(map_err)?;
            to_value(state)
        })
        .await
    }

    #[napi]
    pub async fn list_sources(&self) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let sources = core.list_sources().map_err(map_err)?;
            to_value(sources)
        })
        .await
    }

    #[napi]
    pub async fn list_datasets(&self, source_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let datasets = core
                .list_datasets(&SourceId::new(source_id))
                .map_err(map_err)?;
            to_value(datasets)
        })
        .await
    }

    #[napi]
    pub async fn get_schema(&self, source_id: String, dataset_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let schema = core
                .schema(&SourceId::new(source_id), &DatasetId::new(dataset_id))
                .map_err(map_err)?;
            to_value(schema)
        })
        .await
    }

    #[napi]
    pub async fn get_tree(&self, source_id: String, dataset_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let tree = core
                .get_tree(&SourceId::new(source_id), &DatasetId::new(dataset_id))
                .map_err(map_err)?;
            to_value(tree)
        })
        .await
    }

    #[napi]
    pub async fn set_view_mode(&self, source_id: String, mode: Value) -> NapiResult<Value> {
        let core = self.inner.clone();
        let mode: ViewMode = from_value(mode)?;
        run_blocking(move || {
            let info = core
                .set_view_mode(&SourceId::new(source_id), mode)
                .map_err(map_err)?;
            to_value(info)
        })
        .await
    }

    #[napi]
    pub async fn start_query(
        &self,
        source_id: String,
        dataset_id: String,
        filter: Option<String>,
        tz_offset_secs: Option<i32>,
        page_size: Option<u32>,
        sort: Option<Value>,
    ) -> NapiResult<String> {
        let sort: Vec<SortSpec> = match sort {
            Some(value) => from_value(value)?,
            None => Vec::new(),
        };
        let core = self.inner.clone();
        run_blocking(move || {
            let qid = core
                .query(QueryRequest {
                    source_id: SourceId::new(source_id),
                    dataset_id: DatasetId::new(dataset_id),
                    filter,
                    sort,
                    page_size,
                    tz_offset_secs,
                })
                .map_err(map_err)?;
            Ok(qid.0)
        })
        .await
    }

    #[napi]
    pub async fn fetch_query_page(
        &self,
        query_id: String,
        cursor: Option<String>,
        limit: u32,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let page = core
                .fetch(&QueryId::new(query_id), cursor, limit)
                .map_err(map_err)?;
            to_value(page)
        })
        .await
    }

    #[napi]
    pub async fn count_query(&self, query_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let count = core.count(&QueryId::new(query_id)).map_err(map_err)?;
            to_value(count)
        })
        .await
    }

    #[napi]
    pub async fn query_page(
        &self,
        source_id: String,
        dataset_id: String,
        cursor: Option<String>,
        limit: u32,
        filter: Option<String>,
        tz_offset_secs: Option<i32>,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let qid = core
                .query(QueryRequest {
                    source_id: SourceId::new(source_id),
                    dataset_id: DatasetId::new(dataset_id),
                    filter,
                    sort: Vec::new(),
                    page_size: Some(limit),
                    tz_offset_secs,
                })
                .map_err(map_err)?;
            let page = core.fetch(&qid, cursor, limit).map_err(map_err)?;
            to_value(page)
        })
        .await
    }

    #[napi]
    pub async fn count_dataset(
        &self,
        source_id: String,
        dataset_id: String,
        filter: Option<String>,
        tz_offset_secs: Option<i32>,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let qid = core
                .query(QueryRequest {
                    source_id: SourceId::new(source_id),
                    dataset_id: DatasetId::new(dataset_id),
                    filter,
                    sort: Vec::new(),
                    page_size: None,
                    tz_offset_secs,
                })
                .map_err(map_err)?;
            let count = core.count(&qid).map_err(map_err)?;
            to_value(count)
        })
        .await
    }

    #[napi]
    pub async fn validate_filter(
        &self,
        expr: String,
        source_id: String,
        dataset_id: String,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let validation = core
                .validate_filter(&expr, &SourceId::new(source_id), &DatasetId::new(dataset_id))
                .map_err(map_err)?;
            to_value(validation)
        })
        .await
    }

    #[napi]
    pub async fn cancel_query(&self, query_id: String) -> NapiResult<()> {
        let core = self.inner.clone();
        run_blocking(move || core.cancel_query(&QueryId::new(query_id)).map_err(map_err)).await
    }

    #[napi]
    pub fn timestamp_epochs(&self) -> NapiResult<Value> {
        to_value(self.inner.timestamp_epochs())
    }

    #[napi]
    pub fn interpret_timestamp(
        &self,
        value: Value,
        field_hint: Option<String>,
        format_hint: Option<String>,
        manual_epoch: Option<String>,
        tz_offset_secs: i32,
    ) -> NapiResult<Value> {
        let cell: CellValue = from_value(value)?;
        let cands = self.inner.interpret_timestamp(
            &cell,
            field_hint.as_deref(),
            format_hint.as_deref(),
            manual_epoch.as_deref(),
            tz_offset_secs,
        );
        to_value(cands)
    }

    #[napi]
    pub fn decode_timestamp_candidates(
        &self,
        value: Value,
        tz_offset_secs: i32,
    ) -> NapiResult<Value> {
        let cell: CellValue = from_value(value)?;
        let cands = self
            .inner
            .interpret_timestamp(&cell, None, None, None, tz_offset_secs);
        let mapped: Vec<Value> = cands
            .into_iter()
            .map(|c| {
                serde_json::json!({
                    "epoch": c.epoch,
                    "label_zh": c.label_zh,
                    "utc_ms": (c.unix_ns / 1_000_000) as i64,
                    "iso8601": c.display_local,
                    "iso8601_utc": c.display_utc,
                    "confidence": c.confidence,
                })
            })
            .collect();
        Ok(Value::Array(mapped))
    }

    #[napi]
    pub fn decode_timestamp_value(
        &self,
        value: Value,
        epoch: String,
        tz_offset_secs: i32,
    ) -> NapiResult<Option<String>> {
        let cell: CellValue = from_value(value)?;
        let cands = self.inner.interpret_timestamp(
            &cell,
            None,
            None,
            Some(epoch.as_str()),
            tz_offset_secs,
        );
        Ok(cands.into_iter().next().map(|c| c.display_local))
    }

    #[napi]
    pub async fn raw_size(&self, target: Value) -> NapiResult<i64> {
        let core = self.inner.clone();
        let target: RawTarget = from_value(target)?;
        run_blocking(move || {
            let size = core.raw_size(&target).map_err(map_err)?;
            Ok(size as i64)
        })
        .await
    }

    #[napi]
    pub async fn raw_read_binary(
        &self,
        target: Value,
        offset: i64,
        len: u32,
    ) -> NapiResult<Buffer> {
        let core = self.inner.clone();
        let target: RawTarget = from_value(target)?;
        run_blocking(move || {
            let bytes = core
                .raw_read(&target, offset.max(0) as u64, len as usize)
                .map_err(map_err)?;
            Ok(Buffer::from(bytes))
        })
        .await
    }

    #[napi]
    pub async fn list_pages(
        &self,
        source_id: String,
        start_page: u32,
        limit: u32,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let pages = core
                .list_pages(&SourceId::new(source_id), start_page, limit)
                .map_err(map_err)?;
            to_value(pages)
        })
        .await
    }

    #[napi]
    pub async fn read_page(
        &self,
        source_id: String,
        page_number: u32,
    ) -> NapiResult<NativePageData> {
        let core = self.inner.clone();
        run_blocking(move || {
            let page = core
                .read_page(&SourceId::new(source_id), page_number)
                .map_err(map_err)?;
            Ok(NativePageData {
                summary: to_value(page.summary)?,
                raw_bytes: Buffer::from(page.raw_bytes),
            })
        })
        .await
    }

    #[napi]
    pub async fn open_sqlcipher(
        &self,
        path: String,
        zero_copy: bool,
        copy_dir: Option<String>,
        params: Value,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        let params: SqlCipherParams = from_value(params)?;
        run_blocking(move || {
            let mode = if zero_copy {
                OpenMode::ZeroCopyImmutable
            } else {
                OpenMode::WorkingCopy { copy_dir }
            };
            let info = core.open_sqlcipher(&path, mode, params).map_err(map_err)?;
            to_value(info)
        })
        .await
    }

    #[napi]
    pub async fn execute_sql(
        &self,
        source_id: String,
        sql: String,
        limit: u32,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let res = core
                .execute_sql(&SourceId::new(source_id), &sql, limit)
                .map_err(map_err)?;
            to_value(res)
        })
        .await
    }

    #[napi]
    pub async fn locate_offset(&self, source_id: String, offset: i64) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let res = core
                .locate_offset(&SourceId::new(source_id), offset.max(0) as u64)
                .map_err(map_err)?;
            to_value(res)
        })
        .await
    }

    #[napi]
    pub async fn locate_row(
        &self,
        source_id: String,
        dataset_id: String,
        rowid: i64,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let res = core
                .locate_row(&SourceId::new(source_id), &dataset_id, rowid)
                .map_err(map_err)?;
            to_value(res)
        })
        .await
    }

    #[napi]
    pub async fn decode_blob(&self, target: Value, max_depth: u32) -> NapiResult<Value> {
        let core = self.inner.clone();
        let target: RawTarget = from_value(target)?;
        run_blocking(move || {
            let nodes = core.decode_blob(&target, max_depth).map_err(map_err)?;
            to_value(nodes)
        })
        .await
    }

    #[napi]
    pub fn capabilities(&self) -> NapiResult<Value> {
        to_value(serde_json::json!({
            "supports_sqlcipher": self.inner.supports_sqlcipher(),
        }))
    }

    #[napi]
    pub async fn recover_deleted(
        &self,
        source_id: String,
        max_pages: u32,
        max_results: u32,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let frags = core
                .recover_deleted(
                    &SourceId::new(source_id),
                    max_pages,
                    max_results as usize,
                )
                .map_err(map_err)?;
            to_value(frags)
        })
        .await
    }

    #[napi]
    pub async fn recover_deleted_report(
        &self,
        source_id: String,
        max_pages: u32,
        max_results: u32,
        query: Option<String>,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let report = core
                .recover_deleted_report_filtered(
                    &SourceId::new(source_id),
                    max_pages,
                    max_results as usize,
                    query.as_deref(),
                )
                .map_err(map_err)?;
            to_value(report)
        })
        .await
    }

    #[napi]
    pub async fn match_app_profiles(&self, source_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let profiles = core
                .match_app_profiles(&SourceId::new(source_id))
                .map_err(map_err)?;
            to_value(profiles)
        })
        .await
    }

    #[napi]
    pub async fn translate_offline(&self, req: Value) -> NapiResult<Value> {
        let core = self.inner.clone();
        let req: TranslateRequest = from_value(req)?;
        run_blocking(move || {
            let resp = core.translate_text(&req).map_err(map_err)?;
            to_value(resp)
        })
        .await
    }

    #[napi]
    pub async fn list_plugins(&self, plugins_dir: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let list = core.list_plugins(&PathBuf::from(plugins_dir));
            to_value(list)
        })
        .await
    }

    #[napi]
    pub async fn call_plugin(
        &self,
        plugins_dir: String,
        plugin_id: String,
        method: String,
        params: Value,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let res = core
                .call_plugin(&PathBuf::from(plugins_dir), &plugin_id, &method, params)
                .map_err(map_err)?;
            Ok(res)
        })
        .await
    }

    #[napi]
    pub async fn get_session_log(&self, source_id: Option<String>) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let sid = source_id.map(SourceId::new);
            let events = core.session_log(sid.as_ref()).map_err(map_err)?;
            to_value(events)
        })
        .await
    }

    #[napi]
    pub async fn byte_search(&self, target: Value, mode: Value) -> NapiResult<String> {
        let core = self.inner.clone();
        let target: RawTarget = from_value(target)?;
        let mode: ByteSearchMode = from_value(mode)?;
        run_blocking(move || {
            let id = core.byte_search(&target, mode).map_err(map_err)?;
            Ok(id.0)
        })
        .await
    }

    #[napi]
    pub async fn start_byte_search(&self, target: Value, mode: Value) -> NapiResult<String> {
        let core = self.inner.clone();
        let target: RawTarget = from_value(target)?;
        let mode: ByteSearchMode = from_value(mode)?;
        run_blocking(move || {
            let id = core.start_byte_search(&target, mode).map_err(map_err)?;
            Ok(id.0)
        })
        .await
    }

    #[napi]
    pub async fn search_status(&self, search_id: String) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let st = core
                .search_status(&SearchId::new(search_id))
                .map_err(map_err)?;
            to_value(st)
        })
        .await
    }

    #[napi]
    pub async fn search_hits(
        &self,
        search_id: String,
        page: u32,
        page_size: u32,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let hits = core
                .search_hits(&SearchId::new(search_id), page, page_size)
                .map_err(map_err)?;
            to_value(hits)
        })
        .await
    }

    #[napi]
    pub async fn cancel_search(&self, search_id: String) -> NapiResult<()> {
        let core = self.inner.clone();
        run_blocking(move || {
            core.cancel_search(&SearchId::new(search_id))
                .map_err(map_err)
        })
        .await
    }

    #[napi]
    pub async fn export_dataset(
        &self,
        source_id: String,
        dataset_id: String,
        filter: Option<String>,
        tz_offset_secs: Option<i32>,
        format: Value,
        options: Value,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        let format: ExportFormat = from_value(format)?;
        let options: ExportOptions = from_value(options)?;
        run_blocking(move || {
            let qid = core
                .query(QueryRequest {
                    source_id: SourceId::new(source_id),
                    dataset_id: DatasetId::new(dataset_id),
                    filter,
                    sort: Vec::new(),
                    page_size: None,
                    tz_offset_secs,
                })
                .map_err(map_err)?;
            let result = core.export(&qid, format, options).map_err(map_err)?;
            to_value(result)
        })
        .await
    }

    #[napi]
    pub async fn search_log(
        &self,
        source_id: String,
        query: String,
        is_regex: bool,
        ignore_case: bool,
        strip_ansi: bool,
        max_results: u32,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let result = core
                .search_log(
                    &SourceId::new(source_id),
                    &query,
                    is_regex,
                    ignore_case,
                    strip_ansi,
                    max_results,
                )
                .map_err(map_err)?;
            to_value(result)
        })
        .await
    }

    #[napi]
    pub async fn read_log_window(
        &self,
        source_id: String,
        byte_offset: i64,
        line_no_hint: i64,
        max_lines: u32,
        strip_ansi: bool,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        run_blocking(move || {
            let window = core
                .read_log_window(
                    &SourceId::new(source_id),
                    byte_offset.max(0) as u64,
                    line_no_hint.max(0) as u64,
                    max_lines,
                    strip_ansi,
                )
                .map_err(map_err)?;
            to_value(window)
        })
        .await
    }

    #[napi]
    pub async fn extract_strings(
        &self,
        target: Value,
        encoding: String,
        min_len: u32,
        max_results: u32,
        start_offset: i64,
        max_scan_bytes: u32,
    ) -> NapiResult<Value> {
        let core = self.inner.clone();
        let target: RawTarget = from_value(target)?;
        run_blocking(move || {
            let strings = core
                .extract_strings(
                    &target,
                    &encoding,
                    min_len,
                    max_results,
                    start_offset.max(0) as u64,
                    max_scan_bytes,
                )
                .map_err(map_err)?;
            to_value(strings)
        })
        .await
    }
}
