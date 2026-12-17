//! Core service implementation for ForensicDB Viewer (M1).
//!
//! Combines evidence intake/working-copy isolation, format sniffing (SQLite,
//! plist and raw fallback), view-mode switching and an LRU-capped query store.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};
use forensic_db_byte_search::{
    search_bytes_with_progress, search_reader_with_progress, SearchOptions, SearchOutcome,
    SearchProgressCounters,
};
use forensic_db_evidence::{AuditChainReport, EvidenceManager};
use forensic_db_export::{export_rows_streaming, ExportProvenance};
use forensic_db_filter::ast::Expr;
use forensic_db_filter::{compile_sqlite_where, eval_row, CompiledWhere, DEFAULT_TZ_OFFSET_SECS};
use forensic_db_format_detect::detect_file;
use forensic_db_format_leveldb::{
    entries_to_rows as leveldb_entries_to_rows, leveldb_dataset_schema, leveldb_dataset_summary,
    parse_sstable_file,
};
use forensic_db_format_mmkv::{
    mmkv_dataset_schema, mmkv_dataset_summary, parse_mmkv_encrypted_file, parse_mmkv_file,
    records_to_rows as mmkv_records_to_rows, MmkvRecord,
};
use forensic_db_format_plist::{flatten_plist_rows, parse_plist_file};
use forensic_db_format_protobuf::decode_blob_chain;
use forensic_db_format_sqlite::{
    recover_deleted_fragments, recover_deleted_report, sqlcipher_presets, RecoveredFragment,
    RecoveryReport, SqlCipherPreset, SqlitePageReader, SqliteSource,
};
use forensic_db_plugin_host::{
    builtin_profiles, discover_plugins, match_profiles, translate_offline, AppProfile,
    JsonRpcPluginClient, PluginManifest, TranslateRequest, TranslateResponse, HOST_CAPABILITIES,
};
use forensic_db_timestamp::{
    decode_f64 as ts_decode_f64, decode_i64 as ts_decode_i64, decode_uuid_timestamp,
    interpret_f64 as ts_interpret_f64, interpret_i64 as ts_interpret_i64, TimestampEpoch,
    DEFAULT_TZ_OFFSET_SECS as TS_DEFAULT_TZ_OFFSET_SECS,
};
use forensic_db_format_text::{
    flatten_json_rows, json_dataset_schema, json_dataset_summary, parse_json_tree,
    read_text_lines, text_dataset_schema, text_dataset_summary,
};
use forensic_db_model::{
    FormatDetectionResult, PageAccess, PageData, PageSummary, ParserCapabilities,
};
use forensic_db_service::{
    BlobRefId, ByteSearchHit, ByteSearchMode, Capabilities, CellValue, CountResult, DatasetId,
    DatasetKind, DatasetSchema, DatasetSummary, DecodeNode, ExportFormat, ExportOptions,
    ExportResult, FieldSchema, FilterValidation, HashState, LocateResult, OpenMode, PageResult,
    QueryId, QueryRequest, RawTarget, RegionSpan, RowData, SearchId, Service, ServiceError,
    SessionEvent, SourceId, SourceInfo, SqlCipherParams, SqlQueryResult, TreeNode, VerifyReport,
    ViewMode,
};

const MAX_RAW_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOB_SEARCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EXPORT_BLOB_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PLUGIN_KDF_ITER: u32 = 512_000;
const QUERY_CACHE_CAPACITY: usize = 64;
const SEARCH_CACHE_CAPACITY: usize = 8;
const MAX_NON_PUSHDOWN_SCAN_ROWS: usize = 200_000;
const MAX_EXPORT_ROWS: usize = 1_000_000;
const PLIST_DATASET_ID: &str = "root";
const RAW_DATASET_ID: &str = "raw";
const STREAMING_SCAN_PAGE_SIZE: usize = 1024;

static NEXT_QUERY_ID: AtomicU64 = AtomicU64::new(1);

fn generate_query_id() -> QueryId {
    let counter = NEXT_QUERY_ID.fetch_add(1, AtomicOrdering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    QueryId::new(format!("q-{}-{nanos}-{counter}", std::process::id()))
}

fn generate_search_id() -> SearchId {
    let counter = NEXT_QUERY_ID.fetch_add(1, AtomicOrdering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    SearchId::new(format!("s-{}-{nanos}-{counter}", std::process::id()))
}

fn read_lock<'a, T>(
    lock: &'a RwLock<T>,
    label: &str,
) -> Result<RwLockReadGuard<'a, T>, ServiceError> {
    lock.read()
        .map_err(|_| ServiceError::Internal(format!("{label} lock poisoned")))
}

fn write_lock<'a, T>(
    lock: &'a RwLock<T>,
    label: &str,
) -> Result<RwLockWriteGuard<'a, T>, ServiceError> {
    lock.write()
        .map_err(|_| ServiceError::Internal(format!("{label} lock poisoned")))
}

fn mutex_lock<'a, T>(lock: &'a Mutex<T>, label: &str) -> Result<MutexGuard<'a, T>, ServiceError> {
    lock.lock()
        .map_err(|_| ServiceError::Internal(format!("{label} lock poisoned")))
}

#[allow(clippy::large_enum_variant)]
enum Backend {
    Sqlite(SqliteSource),
    Plist { tree: TreeNode, rows: Vec<RowData> },
    Json { tree: TreeNode, rows: Vec<RowData> },
    Text { label: String, rows: Vec<RowData> },
    LevelDb { rows: Vec<RowData> },
    Mmkv { rows: Vec<RowData> },
    Raw,
}

struct SourceEntry {
    source_id: SourceId,
    original_path: PathBuf,
    open_path: PathBuf,
    wal_path: PathBuf,
    name: String,
    size_bytes: u64,
    mtime_unix_nanos: Option<i128>,
    format: String,
    detection: FormatDetectionResult,
    parser_capabilities: ParserCapabilities,
    mode: OpenMode,
    working_copy_dir: Option<PathBuf>,
    closing_cancel: Arc<AtomicBool>,
    sqlcipher_params: Option<SqlCipherParams>,
    view_mode: RwLock<ViewMode>,
    backend: RwLock<Backend>,
}

struct QueryEntry {
    source_id: SourceId,
    dataset_id: DatasetId,
    sort: Vec<forensic_db_service::SortSpec>,
    cancel: Arc<AtomicBool>,
    filter: Option<QueryFilter>,
}

struct QueryFilter {
    raw: String,
    expr: Expr,
    schema: DatasetSchema,
    tz_offset_secs: i32,
    pushdown: Option<CompiledWhere>,
}

struct QueryStore {
    entries: HashMap<QueryId, Arc<QueryEntry>>,
    order: VecDeque<QueryId>,
    capacity: usize,
}

impl QueryStore {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    fn insert(&mut self, id: QueryId, entry: Arc<QueryEntry>) {
        while self.entries.len() >= self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.entries.remove(&oldest);
                }
                None => break,
            }
        }
        self.order.push_back(id.clone());
        self.entries.insert(id, entry);
    }

    fn get(&mut self, id: &QueryId) -> Option<Arc<QueryEntry>> {
        let entry = self.entries.get(id).cloned()?;
        if let Some(position) = self.order.iter().position(|existing| existing == id) {
            if let Some(found) = self.order.remove(position) {
                self.order.push_back(found);
            }
        }
        Some(entry)
    }

    fn remove_source(&mut self, source_id: &SourceId) {
        for entry in self.entries.values() {
            if &entry.source_id == source_id {
                entry.cancel.store(true, AtomicOrdering::Relaxed);
            }
        }
        self.entries
            .retain(|_, entry| &entry.source_id != source_id);
        let entries = &self.entries;
        self.order.retain(|id| entries.contains_key(id));
    }

    /// Cancel all queries belonging to `source_id` without deleting any entry.
    /// Returns the cancel flags that were previously `false` so a failed close
    /// can roll back only the flags it actually changed.
    fn cancel_source(&mut self, source_id: &SourceId) -> Vec<Arc<AtomicBool>> {
        let mut cancelled = Vec::new();
        for entry in self.entries.values() {
            if &entry.source_id == source_id
                && !entry.cancel.swap(true, AtomicOrdering::Relaxed)
            {
                cancelled.push(entry.cancel.clone());
            }
        }
        cancelled
    }
}

/// Live status of an asynchronous byte search task.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SearchStatus {
    pub search_id: String,
    pub state: String, // "running" | "completed" | "cancelled" | "failed"
    pub hit_count: usize,
    pub truncated: bool,
    pub truncated_reason: Option<String>,
    pub scanned_bytes: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
}

struct SearchProgress {
    state: String,
    hits: Vec<ByteSearchHit>,
    truncated: bool,
    truncated_reason: Option<String>,
    scanned_bytes: u64,
    total_bytes: u64,
    error: Option<String>,
}

type SearchDoneHandle = Arc<(Mutex<bool>, Condvar)>;

struct SearchDoneGuard(SearchDoneHandle);

impl Drop for SearchDoneGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_all();
        }
    }
}

fn wait_search_done(done: &(Mutex<bool>, Condvar), timeout: Duration) {
    let (lock, cvar) = done;
    if let Ok(guard) = lock.lock() {
        let _ = cvar.wait_timeout_while(guard, timeout, |finished| !*finished);
    }
}

struct SearchSession {
    source_id: SourceId,
    cancel: Arc<AtomicBool>,
    scanned_bytes: Arc<AtomicU64>,
    total_bytes: Arc<AtomicU64>,
    live_hit_count: Arc<AtomicUsize>,
    done: SearchDoneHandle,
    progress: Arc<Mutex<SearchProgress>>,
}

struct SearchStore {
    entries: HashMap<SearchId, SearchSession>,
    order: VecDeque<SearchId>,
    /// Evicted workers that were cancelled and are still winding down; tracked
    /// until finished so `close_with_report` can wait for all handles to close.
    draining: Vec<(SourceId, SearchDoneHandle)>,
    capacity: usize,
}

impl SearchStore {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            draining: Vec::new(),
            capacity,
        }
    }

    fn prune_finished_draining(&mut self) {
        self.draining.retain(|(_, done)| {
            done.0.lock().map(|finished| !*finished).unwrap_or(false)
        });
    }

    fn insert(&mut self, id: SearchId, session: SearchSession) {
        self.prune_finished_draining();
        while self.entries.len() >= self.capacity {
            // Prefer evicting the oldest non-running session; if all are running,
            // cancel the oldest running session and track its completion handle
            // in `draining` so no worker runs detached from lifecycle management.
            let evict_idx = self
                .order
                .iter()
                .position(|existing| {
                    self.entries
                        .get(existing)
                        .and_then(|s| s.progress.lock().ok().map(|p| p.state != "running"))
                        .unwrap_or(true)
                })
                .unwrap_or(0);
            match self.order.remove(evict_idx) {
                Some(oldest) => {
                    if let Some(evicted) = self.entries.remove(&oldest) {
                        evicted.cancel.store(true, AtomicOrdering::Relaxed);
                        let still_running = evicted
                            .done
                            .0
                            .lock()
                            .map(|finished| !*finished)
                            .unwrap_or(false);
                        if still_running {
                            self.draining.push((evicted.source_id, evicted.done));
                        }
                    }
                }
                None => break,
            }
        }
        self.order.push_back(id.clone());
        self.entries.insert(id, session);
    }

    fn remove(&mut self, id: &SearchId) {
        if let Some(removed) = self.entries.remove(id) {
            removed.cancel.store(true, AtomicOrdering::Relaxed);
        }
        self.order.retain(|existing| existing != id);
    }

    fn remove_source(&mut self, source_id: &SourceId) -> Vec<SearchDoneHandle> {
        self.prune_finished_draining();
        let mut wait_handles = Vec::new();
        for session in self.entries.values() {
            if &session.source_id == source_id {
                session.cancel.store(true, AtomicOrdering::Relaxed);
                wait_handles.push(session.done.clone());
            }
        }
        self.entries
            .retain(|_, session| &session.source_id != source_id);
        let entries = &self.entries;
        self.order.retain(|id| entries.contains_key(id));

        let mut remaining_draining = Vec::new();
        for (sid, done) in self.draining.drain(..) {
            if &sid == source_id {
                wait_handles.push(done);
            } else {
                remaining_draining.push((sid, done));
            }
        }
        self.draining = remaining_draining;
        wait_handles
    }

    /// Cancel all running searches belonging to `source_id` and collect their
    /// completion handles (including matching `draining` workers) without
    /// deleting any entry.
    fn cancel_source(&mut self, source_id: &SourceId) -> Vec<SearchDoneHandle> {
        let mut wait_handles = Vec::new();
        for session in self.entries.values() {
            if &session.source_id == source_id {
                session.cancel.store(true, AtomicOrdering::Relaxed);
                wait_handles.push(session.done.clone());
            }
        }
        for (sid, done) in &self.draining {
            if sid == source_id {
                wait_handles.push(done.clone());
            }
        }
        wait_handles
    }
}

/// M1 implementation of the stable [`Service`] contract.
pub struct CoreService {
    evidence: EvidenceManager,
    sources: RwLock<HashMap<SourceId, Arc<SourceEntry>>>,
    queries: Mutex<QueryStore>,
    searches: Mutex<SearchStore>,
    blobs: Mutex<HashMap<BlobRefId, SourceId>>,
    pending_ephemeral_cleanup: Mutex<HashMap<SourceId, Option<Arc<SourceEntry>>>>,
}

impl CoreService {
    /// Create a service rooted at `sidecar_root` (working copies and session
    /// log live below this directory).
    pub fn new(sidecar_root: Option<PathBuf>) -> Result<Self, ServiceError> {
        Ok(Self {
            evidence: EvidenceManager::new(sidecar_root),
            sources: RwLock::new(HashMap::new()),
            queries: Mutex::new(QueryStore::new(QUERY_CACHE_CAPACITY)),
            searches: Mutex::new(SearchStore::new(SEARCH_CACHE_CAPACITY)),
            blobs: Mutex::new(HashMap::new()),
            pending_ephemeral_cleanup: Mutex::new(HashMap::new()),
        })
    }

    /// Whether this binary was compiled with the `sqlcipher` feature enabled.
    pub fn supports_sqlcipher(&self) -> bool {
        forensic_db_format_sqlite::SQLCIPHER_ENABLED
    }

    /// Block until the background original-evidence hash finishes.
    pub fn wait_hash(&self, source_id: &SourceId) -> Result<HashState, ServiceError> {
        self.evidence.wait_hash(source_id)
    }

    /// Locate the physical page and byte offset of a SQLite table row by `rowid`.
    pub fn locate_row(
        &self,
        source_id: &SourceId,
        dataset_id: &str,
        rowid: i64,
    ) -> Result<LocateResult, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "row-to-offset lookup is only supported for SQLite sources".to_string(),
            ));
        }
        let table_name = dataset_id
            .strip_prefix("table:")
            .or_else(|| dataset_id.strip_prefix("view:"))
            .unwrap_or(dataset_id);
        let root_page = {
            let backend = read_lock(&source.backend, "backend")?;
            match &*backend {
                Backend::Sqlite(sqlite) => sqlite
                    .rootpage_table_map()?
                    .into_iter()
                    .find_map(|(rp, name)| (name == table_name).then_some(rp)),
                _ => None,
            }
        }
        .ok_or_else(|| {
            ServiceError::NotFound(format!(
                "cannot resolve rootpage for SQLite table '{table_name}'"
            ))
        })?;

        let reader = SqlitePageReader::open(&source.open_path).map_err(ServiceError::Io)?;
        let Some((page_no, file_offset)) = reader
            .locate_rowid(root_page, rowid)
            .map_err(ServiceError::Io)?
        else {
            return Err(ServiceError::NotFound(format!(
                "rowid {rowid} not found in main database B-Tree for '{table_name}' (row may reside only in -wal)"
            )));
        };

        let mut located = self.locate_offset(source_id, file_offset)?;
        located.table = Some(table_name.to_string());
        located.rowid = Some(rowid);
        located.description = Some(format!(
            "表 {table_name} rowid={rowid} 位于第 {page_no} 页，文件偏移 0x{file_offset:x}（页内偏移 +0x{:x}）",
            file_offset % u64::from(located.page_size)
        ));
        Ok(located)
    }

    /// Scan SQLite unallocated gaps, freeblocks, freelist, and superseded WAL frames,
    /// returning a structured [`RecoveryReport`] with coverage and truncation stats.
    pub fn recover_deleted_report(
        &self,
        source_id: &SourceId,
        max_pages: u32,
        max_results: usize,
    ) -> Result<RecoveryReport, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "deleted-record recovery is currently supported for SQLite sources".to_string(),
            ));
        }
        recover_deleted_report(&source.open_path, max_pages, max_results).map_err(ServiceError::Io)
    }

    /// Scan SQLite unallocated gaps, freeblocks, and freelist pages for deleted text fragments.
    pub fn recover_deleted(
        &self,
        source_id: &SourceId,
        max_pages: u32,
        max_results: usize,
    ) -> Result<Vec<RecoveredFragment>, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "deleted-record recovery is currently supported for SQLite sources".to_string(),
            ));
        }
        recover_deleted_fragments(&source.open_path, max_pages, max_results)
            .map_err(ServiceError::Io)
    }

    /// Match built-in declarative App semantic profiles against an open SQLite source's tables.
    pub fn match_app_profiles(&self, source_id: &SourceId) -> Result<Vec<AppProfile>, ServiceError> {
        let datasets = self.list_datasets(source_id)?;
        let table_names: Vec<String> = datasets.into_iter().map(|d| d.name).collect();
        let all = builtin_profiles();
        Ok(match_profiles(&all, &table_names))
    }

    /// Run optional local offline translation via Argos Translate CLI.
    pub fn translate_text(
        &self,
        req: &TranslateRequest,
    ) -> Result<TranslateResponse, ServiceError> {
        translate_offline(req).map_err(ServiceError::Io)
    }

    /// Start an asynchronous byte search in a background worker thread and return
    /// its [`SearchId`] immediately so the UI can poll progress and cancel mid-scan.
    pub fn start_byte_search(
        &self,
        target: &RawTarget,
        mode: ByteSearchMode,
    ) -> Result<SearchId, ServiceError> {
        let source_id = self.target_source_id(target)?;
        let search_id = generate_search_id();
        let cancel = Arc::new(AtomicBool::new(false));
        let scanned_bytes = Arc::new(AtomicU64::new(0));
        let total_bytes = Arc::new(AtomicU64::new(0));
        let live_hit_count = Arc::new(AtomicUsize::new(0));

        // Prepare lightweight owned target handles without blocking on full BLOB reads.
        enum PreparedTarget {
            File(PathBuf),
            Empty,
            Blob(Arc<SourceEntry>, BlobRefId),
        }
        let prepared = match target {
            RawTarget::SourceMain(id) => {
                let source = self.get_source(id)?;
                if let Ok(meta) = std::fs::metadata(&source.open_path) {
                    total_bytes.store(meta.len(), AtomicOrdering::Relaxed);
                }
                PreparedTarget::File(source.open_path.clone())
            }
            RawTarget::SourceWal(id) => {
                let source = self.get_source(id)?;
                if source.wal_path.exists() {
                    if let Ok(meta) = std::fs::metadata(&source.wal_path) {
                        total_bytes.store(meta.len(), AtomicOrdering::Relaxed);
                    }
                    PreparedTarget::File(source.wal_path.clone())
                } else {
                    PreparedTarget::Empty
                }
            }
            RawTarget::Blob(blob_id) => {
                let source = self.find_blob_source(blob_id)?;
                PreparedTarget::Blob(source, blob_id.clone())
            }
        };

        let progress = Arc::new(Mutex::new(SearchProgress {
            state: "running".to_string(),
            hits: Vec::new(),
            truncated: false,
            truncated_reason: None,
            scanned_bytes: 0,
            total_bytes: total_bytes.load(AtomicOrdering::Relaxed),
            error: None,
        }));

        let done = Arc::new((Mutex::new(false), Condvar::new()));

        {
            let mut store = mutex_lock(&self.searches, "searches")?;
            store.insert(
                search_id.clone(),
                SearchSession {
                    source_id: source_id.clone(),
                    cancel: cancel.clone(),
                    scanned_bytes: scanned_bytes.clone(),
                    total_bytes: total_bytes.clone(),
                    live_hit_count: live_hit_count.clone(),
                    done: done.clone(),
                    progress: progress.clone(),
                },
            );
        }

        let logger = self.evidence.logger().clone();
        let worker_sid = search_id.clone();
        let worker_source = source_id.clone();
        let target_lbl = target_label(target).to_string();
        let mode_lbl = byte_search_mode_label(&mode).to_string();
        let worker_scanned = scanned_bytes.clone();
        let worker_total = total_bytes.clone();
        let worker_hits = live_hit_count.clone();
        let worker_done = done.clone();

        let spawn_res = std::thread::Builder::new()
            .name("fdbv-byte-search".to_string())
            .spawn(move || {
                let _done_guard = SearchDoneGuard(worker_done);
                let options = SearchOptions::default();
                let counters = SearchProgressCounters {
                    scanned_bytes: Some(worker_scanned.as_ref()),
                    hit_count: Some(worker_hits.as_ref()),
                };
                let res: Result<SearchOutcome, ServiceError> = match prepared {
                    PreparedTarget::File(path) => match File::open(&path) {
                        Ok(mut file) => match file.metadata() {
                            Ok(meta) => {
                                worker_total.store(meta.len(), AtomicOrdering::Relaxed);
                                search_reader_with_progress(
                                    &mut file,
                                    meta.len(),
                                    &mode,
                                    &options,
                                    Some(cancel.as_ref()),
                                    Some(&counters),
                                )
                            }
                            Err(e) => Err(ServiceError::Io(e.to_string())),
                        },
                        Err(e) => Err(ServiceError::Io(e.to_string())),
                    },
                    PreparedTarget::Empty => Ok(SearchOutcome {
                        hits: Vec::new(),
                        truncated: false,
                        truncated_reason: None,
                        scanned_bytes: 0,
                        total_bytes: 0,
                    }),
                    PreparedTarget::Blob(source, blob_id) => {
                        match read_blob_bytes_bounded(
                            &source,
                            &blob_id,
                            MAX_BLOB_SEARCH_BYTES,
                            Some(cancel.as_ref()),
                        ) {
                            Ok(bytes) => {
                                worker_total.store(bytes.len() as u64, AtomicOrdering::Relaxed);
                                search_bytes_with_progress(
                                    &bytes,
                                    &mode,
                                    &options,
                                    Some(cancel.as_ref()),
                                    Some(&counters),
                                )
                            }
                            Err(err) => Err(err),
                        }
                    }
                };

                if let Ok(mut guard) = progress.lock() {
                    match res {
                        Ok(outcome) => {
                            let hit_count = outcome.hits.len();
                            worker_scanned.store(outcome.scanned_bytes, AtomicOrdering::Relaxed);
                            worker_total.store(outcome.total_bytes, AtomicOrdering::Relaxed);
                            worker_hits.store(hit_count, AtomicOrdering::Relaxed);
                            guard.hits = outcome.hits;
                            guard.truncated = outcome.truncated;
                            guard.truncated_reason = outcome.truncated_reason;
                            guard.scanned_bytes = outcome.scanned_bytes;
                            guard.total_bytes = outcome.total_bytes;
                            guard.state = "completed".to_string();
                            let mut meta = BTreeMap::new();
                            meta.insert("search_id".to_string(), worker_sid.to_string());
                            meta.insert("target".to_string(), target_lbl);
                            meta.insert("mode".to_string(), mode_lbl);
                            meta.insert("hits".to_string(), hit_count.to_string());
                            let _ = logger.log(Some(worker_source), "byte_search", meta);
                        }
                        Err(ServiceError::Cancelled(_)) => {
                            guard.scanned_bytes = worker_scanned.load(AtomicOrdering::Relaxed);
                            guard.total_bytes = worker_total.load(AtomicOrdering::Relaxed);
                            guard.state = "cancelled".to_string();
                        }
                        Err(err) => {
                            guard.scanned_bytes = worker_scanned.load(AtomicOrdering::Relaxed);
                            guard.total_bytes = worker_total.load(AtomicOrdering::Relaxed);
                            guard.state = "failed".to_string();
                            guard.error = Some(err.to_string());
                        }
                    }
                }
            });

        if let Err(e) = spawn_res {
            if let Ok(mut finished) = done.0.lock() {
                *finished = true;
                done.1.notify_all();
            }
            if let Ok(mut store) = self.searches.lock() {
                store.remove(&search_id);
            }
            return Err(ServiceError::Internal(format!(
                "failed to spawn search worker: {e}"
            )));
        }

        Ok(search_id)
    }

    /// Query the live progress/state of an asynchronous byte search task.
    pub fn search_status(&self, search_id: &SearchId) -> Result<SearchStatus, ServiceError> {
        let store = mutex_lock(&self.searches, "searches")?;
        let session = store
            .entries
            .get(search_id)
            .ok_or_else(|| ServiceError::NotFound(format!("search not found: {search_id}")))?;
        let guard = mutex_lock(&session.progress, "search_progress")?;
        let is_running = guard.state == "running";
        let hit_count = if is_running {
            session.live_hit_count.load(AtomicOrdering::Relaxed)
        } else {
            guard.hits.len()
        };
        let scanned_bytes = if is_running {
            session.scanned_bytes.load(AtomicOrdering::Relaxed)
        } else {
            guard.scanned_bytes
        };
        let total_bytes = if is_running {
            session.total_bytes.load(AtomicOrdering::Relaxed)
        } else {
            guard.total_bytes
        };
        Ok(SearchStatus {
            search_id: search_id.to_string(),
            state: guard.state.clone(),
            hit_count,
            truncated: guard.truncated,
            truncated_reason: guard.truncated_reason.clone(),
            scanned_bytes,
            total_bytes,
            error: guard.error.clone(),
        })
    }

    /// Close a source and return its single final `VerifyReport` (avoiding double full-file hashing).
    ///
    /// Order (V3-03 / R2-03): detach source from registry -> set `closing_cancel` ->
    /// cancel & drain all in-flight queries, searches, SQL console calls, and blob refs ->
    /// wait until all background workers and `Arc<SourceEntry>` handles are released ->
    /// only then delete working copy via `evidence.close_evidence`. If handles are still
    /// busy after the drain timeout, re-attach the source and return an explicit Busy error
    /// instead of deleting an in-use working copy or swallowing removal failures.
    ///
    /// Busy rollback restores `closing_cancel` and the active `QueryId` cancel flags, but
    /// in-flight byte searches that already received a cancel signal during the drain keep
    /// their `cancelled` state (or finish as `completed`); their status remains queryable
    /// and new searches can be started on the restored source.
    pub fn close_with_report(&self, source_id: &SourceId) -> Result<VerifyReport, ServiceError> {
        self.close_with_report_with_timeout(source_id, Duration::from_secs(5))
    }

    fn close_with_report_with_timeout(
        &self,
        source_id: &SourceId,
        drain_timeout: Duration,
    ) -> Result<VerifyReport, ServiceError> {
        let removed = {
            let mut map = write_lock(&self.sources, "sources")?;
            map.remove(source_id)
        };
        let Some(removed_source) = removed else {
            return Err(ServiceError::NotFound(format!(
                "evidence source is not open: {source_id}"
            )));
        };

        // 1. Signal source-level cancellation and cancel running queries/searches
        //    without deleting entries yet, so a busy/failed close can roll back.
        removed_source
            .closing_cancel
            .store(true, AtomicOrdering::Relaxed);
        let cancelled_query_flags = {
            let mut store = mutex_lock(&self.queries, "queries")?;
            store.cancel_source(source_id)
        };
        let search_wait_handles = {
            let mut store = mutex_lock(&self.searches, "searches")?;
            store.cancel_source(source_id)
        };

        // 2. Wait for in-flight search workers to wind down and release file handles.
        let drain_deadline = Instant::now() + drain_timeout;
        for done in &search_wait_handles {
            let remaining = drain_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            wait_search_done(done, remaining);
        }

        // 3. Wait until all in-flight query/execute_sql threads drop their Arc<SourceEntry>
        //    so SQLite connections are closed before deleting the working copy.
        while Arc::strong_count(&removed_source) > 1 && Instant::now() < drain_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let searches_finished = search_wait_handles.iter().all(|done| {
            done.0
                .lock()
                .map(|finished| *finished)
                .unwrap_or(true)
        });
        if Arc::strong_count(&removed_source) > 1 || !searches_finished {
            // Busy: restore the source, its closing flag, and only the query
            // cancel flags that this close attempt flipped to `true`.
            removed_source
                .closing_cancel
                .store(false, AtomicOrdering::Relaxed);
            for flag in &cancelled_query_flags {
                flag.store(false, AtomicOrdering::Relaxed);
            }
            if let Ok(mut map) = write_lock(&self.sources, "sources") {
                map.insert(source_id.clone(), removed_source);
            }
            return Err(ServiceError::Busy(format!(
                "source '{source_id}' is busy: active operations did not finish before close timeout"
            )));
        }

        // 4. Release backend file handles before deleting the working copy.
        let previous_backend = {
            let previous = {
                let mut backend = write_lock(&removed_source.backend, "backend")?;
                std::mem::replace(&mut *backend, Backend::Raw)
            };
            match previous {
                // Drop SQLite connections immediately so Windows can delete files.
                Backend::Sqlite(sqlite) => {
                    drop(sqlite);
                    None
                }
                other => Some(other),
            }
        };

        match self.evidence.close_evidence(source_id) {
            Ok(report) => {
                if let Ok(mut store) = self.queries.lock() {
                    store.remove_source(source_id);
                }
                if let Ok(mut store) = self.searches.lock() {
                    store.remove_source(source_id);
                }
                if let Ok(mut registry) = self.blobs.lock() {
                    registry.retain(|_, registered| registered != source_id);
                }
                drop(removed_source);
                Ok(report)
            }
            Err(err) => {
                // R4-01: Distinguish pre-cleanup failures from post-cleanup errors.
                // If `EvidenceManager` already unregistered the source (its working
                // copy was removed and only `verify_original`/`close_log` failed),
                // never re-insert a zombie entry into `self.sources`.
                if !self.evidence.is_active(source_id) {
                    if let Ok(mut store) = self.queries.lock() {
                        store.remove_source(source_id);
                    }
                    if let Ok(mut store) = self.searches.lock() {
                        store.remove_source(source_id);
                    }
                    if let Ok(mut registry) = self.blobs.lock() {
                        registry.retain(|_, registered| registered != source_id);
                    }
                    drop(removed_source);
                    return Err(err);
                }

                let view_mode = read_lock(&removed_source.view_mode, "view_mode")
                    .map(|guard| guard.clone())
                    .unwrap_or(ViewMode::MainWithWal);
                let restore_result: Result<(), ServiceError> = match previous_backend {
                    Some(backend) => match write_lock(&removed_source.backend, "backend") {
                        Ok(mut slot) => {
                            *slot = backend;
                            Ok(())
                        }
                        Err(lock_err) => Err(lock_err),
                    },
                    None => {
                        // R5-02: Verify working copy and all copied companions (e.g. `-wal`)
                        // are still intact before reopening SQLite/SQLCipher so a partial
                        // `remove_dir_all` never re-exposes a stale WAL-missing view.
                        if let Err(intact_err) = self.evidence.verify_working_copy_intact(source_id)
                        {
                            Err(intact_err)
                        } else {
                            let reopened = if let Some(params) =
                                removed_source.sqlcipher_params.clone()
                            {
                                SqliteSource::open_sqlcipher(
                                    source_id.clone(),
                                    removed_source.open_path.clone(),
                                    view_mode,
                                    &params,
                                )
                            } else {
                                SqliteSource::open(
                                    source_id.clone(),
                                    removed_source.open_path.clone(),
                                    view_mode,
                                )
                            };
                            match reopened {
                                Ok(sqlite) => match write_lock(&removed_source.backend, "backend") {
                                    Ok(mut slot) => {
                                        *slot = Backend::Sqlite(sqlite);
                                        Ok(())
                                    }
                                    Err(lock_err) => Err(lock_err),
                                },
                                Err(reopen_err) => Err(reopen_err),
                            }
                        }
                    }
                };
                if let Err(reopen_err) = restore_result {
                    // Never silently downgrade to `Backend::Raw` and re-register a
                    // half-broken source; detach it for deferred cleanup instead.
                    if let Ok(mut store) = self.queries.lock() {
                        store.remove_source(source_id);
                    }
                    if let Ok(mut store) = self.searches.lock() {
                        store.remove_source(source_id);
                    }
                    if let Ok(mut registry) = self.blobs.lock() {
                        registry.retain(|_, registered| registered != source_id);
                    }
                    if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
                        pending.insert(source_id.clone(), None);
                    }
                    drop(removed_source);
                    return Err(ServiceError::Io(format!(
                        "{err}; backend could not be reopened ({reopen_err}), source detached for deferred cleanup"
                    )));
                }
                removed_source
                    .closing_cancel
                    .store(false, AtomicOrdering::Relaxed);
                for flag in &cancelled_query_flags {
                    flag.store(false, AtomicOrdering::Relaxed);
                }
                if let Ok(mut map) = write_lock(&self.sources, "sources") {
                    map.insert(source_id.clone(), removed_source);
                }
                Err(err)
            }
        }
    }

    fn remove_pending_ephemeral_cleanup(&self, source_id: &SourceId) {
        if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
            pending.remove(source_id);
        }
    }

    fn cleanup_source_aux_state(&self, source_id: &SourceId) {
        if let Ok(mut store) = self.queries.lock() {
            store.remove_source(source_id);
        }
        if let Ok(mut store) = self.searches.lock() {
            store.remove_source(source_id);
        }
        if let Ok(mut registry) = self.blobs.lock() {
            registry.retain(|_, registered| registered != source_id);
        }
    }

    /// Retry cleanup of ephemeral sources whose close timed out or failed,
    /// returning the number of entries still pending afterwards.
    pub fn retry_pending_ephemeral_cleanups(&self) -> usize {
        let pending: Vec<SourceId> = self
            .pending_ephemeral_cleanup
            .lock()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default();
        for source_id in pending {
            let _ = self.close_ephemeral_source_with_timeout(&source_id, Duration::from_secs(2));
        }
        self.pending_ephemeral_cleanup
            .lock()
            .map(|guard| guard.len())
            .unwrap_or(0)
    }

    /// Lightweight close for ephemeral plugin-opened sources (R2-01):
    /// skips waiting for background SHA-256 and skips secondary full-file rehash
    /// so plugin timeout cleanup completes immediately.
    fn close_ephemeral_source(&self, source_id: &SourceId) -> Result<(), ServiceError> {
        self.close_ephemeral_source_with_timeout(source_id, Duration::from_secs(2))
    }

    fn close_ephemeral_source_with_timeout(
        &self,
        source_id: &SourceId,
        drain_timeout: Duration,
    ) -> Result<(), ServiceError> {
        let mut removed = {
            let mut map = write_lock(&self.sources, "sources")?;
            map.remove(source_id)
        };
        let mut detached_pending = false;
        if removed.is_none() {
            if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
                match pending.remove(source_id) {
                    Some(Some(entry)) => removed = Some(entry),
                    Some(None) => detached_pending = true,
                    None => {}
                }
            }
            if removed.is_none() && !detached_pending && !self.evidence.is_active(source_id) {
                return Ok(());
            }
        }

        let Some(removed_source) = removed else {
            // Source metadata was already detached (R4-01) or only
            // `EvidenceManager` still holds it; retry lightweight cleanup.
            let close_result = self.evidence.close_evidence_fast(source_id);
            if close_result.is_err() && self.evidence.is_active(source_id) {
                if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
                    pending.insert(source_id.clone(), None);
                }
                return close_result;
            }
            self.remove_pending_ephemeral_cleanup(source_id);
            return close_result;
        };

        removed_source
            .closing_cancel
            .store(true, AtomicOrdering::Relaxed);
        {
            let mut store = mutex_lock(&self.queries, "queries")?;
            let _ = store.cancel_source(source_id);
        }
        let search_wait_handles = {
            let mut store = mutex_lock(&self.searches, "searches")?;
            store.cancel_source(source_id)
        };

        let drain_deadline = Instant::now() + drain_timeout;
        for done in &search_wait_handles {
            let remaining = drain_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            wait_search_done(done, remaining);
        }
        while Arc::strong_count(&removed_source) > 1 && Instant::now() < drain_deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        let searches_finished = search_wait_handles.iter().all(|done| {
            done.0
                .lock()
                .map(|finished| *finished)
                .unwrap_or(true)
        });
        if Arc::strong_count(&removed_source) > 1 || !searches_finished {
            // R4-02: keep busy ephemeral sources quarantined in the internal
            // pending cleanup queue, never re-exposed via `list_sources()`.
            if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
                pending.insert(source_id.clone(), Some(removed_source));
            }
            let mut meta = BTreeMap::new();
            meta.insert("timeout_ms".to_string(), drain_timeout.as_millis().to_string());
            let _ = self
                .evidence
                .logger()
                .log(Some(source_id.clone()), "ephemeral_close_busy", meta);
            return Err(ServiceError::Busy(format!(
                "ephemeral source '{source_id}' is busy: active operations did not finish before close timeout"
            )));
        }

        {
            let mut backend = write_lock(&removed_source.backend, "backend")?;
            *backend = Backend::Raw;
        }
        let close_result = self.evidence.close_evidence_fast(source_id);
        if close_result.is_err() && self.evidence.is_active(source_id) {
            let working_copy_dir = removed_source.working_copy_dir.clone();
            let err_text = close_result
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_default();
            if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
                pending.insert(source_id.clone(), Some(removed_source));
            }
            let mut meta = BTreeMap::new();
            meta.insert("error".to_string(), err_text);
            if let Some(copy_dir) = &working_copy_dir {
                meta.insert("path".to_string(), copy_dir.display().to_string());
            }
            let _ = self
                .evidence
                .logger()
                .log(Some(source_id.clone()), "ephemeral_close_failed", meta);
            return close_result;
        }

        self.cleanup_source_aux_state(source_id);
        self.remove_pending_ephemeral_cleanup(source_id);
        drop(removed_source);
        close_result
    }

    /// Verify the SHA-256 hash chain of `sessions.jsonl`.
    pub fn verify_session_chain(&self) -> Result<AuditChainReport, ServiceError> {
        self.evidence.logger().verify_chain()
    }

    /// Return built-in SQLCipher presets for common forensic targets.
    pub fn sqlcipher_presets(&self) -> Vec<SqlCipherPreset> {
        sqlcipher_presets()
    }

    /// Decrypt and parse an AES-128-CFB encrypted MMKV file (using `.crc` IV or explicit 16-byte hex IV).
    pub fn decrypt_mmkv(
        &self,
        path: &Path,
        crypt_key: &str,
        iv_hex: Option<&str>,
    ) -> Result<Vec<MmkvRecord>, ServiceError> {
        let iv_override = match iv_hex {
            Some(h) => {
                let bytes = decode_hex_str(h).map_err(ServiceError::InvalidArgument)?;
                if bytes.len() != 16 {
                    return Err(ServiceError::InvalidArgument(
                        "MMKV IV hex must decode to exactly 16 bytes".to_string(),
                    ));
                }
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&bytes);
                Some(arr)
            }
            None => None,
        };
        parse_mmkv_encrypted_file(path, crypt_key.as_bytes(), iv_override)
    }

    /// Discover installed out-of-process plugins in `plugins_dir`.
    pub fn list_plugins(&self, plugins_dir: &Path) -> Vec<PluginManifest> {
        discover_plugins(plugins_dir)
    }

    /// Spawn a discovered plugin by `plugin_id`, invoke `method` with `params`
    /// over bidirectional JSON-RPC 2.0 stdio (servicing `host.sqlite.query`,
    /// `host.blob.decode`, and `host.timestamp.decode` callbacks), and return its result.
    pub fn call_plugin(
        &self,
        plugins_dir: &Path,
        plugin_id: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ServiceError> {
        self.call_plugin_with_timeout(
            plugins_dir,
            plugin_id,
            method,
            params,
            Duration::from_secs(60),
        )
    }

    /// Spawn a discovered plugin with an explicit wall-clock timeout enforced
    /// across both RPC waiting and reverse host callbacks (including DB copy,
    /// SQLite lock wait, prepare, and step).
    pub fn call_plugin_with_timeout(
        &self,
        plugins_dir: &Path,
        plugin_id: &str,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, ServiceError> {
        let manifests = discover_plugins(plugins_dir);
        let manifest = manifests
            .into_iter()
            .find(|m| m.id == plugin_id)
            .ok_or_else(|| ServiceError::NotFound(format!("plugin not found: {plugin_id}")))?;
        let mut client = JsonRpcPluginClient::spawn(&manifest).map_err(ServiceError::Io)?;

        let mut enriched_params = params;
        if let Some(obj) = enriched_params.as_object_mut() {
            obj.entry("_host_capabilities".to_string())
                .or_insert_with(|| serde_json::json!(HOST_CAPABILITIES));
        }

        let mut opened_sources: HashMap<String, SourceId> = HashMap::new();
        let rpc_result = client.call_with_host_deadline(
            method,
            enriched_params,
            timeout,
            |cb_method, cb_params, deadline| {
                self.handle_plugin_host_call(cb_method, cb_params, &mut opened_sources, deadline)
            },
        );

        for sid in opened_sources.values() {
            if let Err(err) = self.close_ephemeral_source(sid) {
                let mut meta = BTreeMap::new();
                meta.insert("error".to_string(), err.to_string());
                let _ = self
                    .evidence
                    .logger()
                    .log(Some(sid.clone()), "ephemeral_close_failed", meta);
                let mut warning = BTreeMap::new();
                warning.insert("code".to_string(), "ephemeral_cleanup_deferred".to_string());
                warning.insert("source_id".to_string(), sid.to_string());
                warning.insert("error".to_string(), err.to_string());
                let _ = self
                    .evidence
                    .logger()
                    .log(Some(sid.clone()), "warning", warning);
            }
        }
        let remaining = self.retry_pending_ephemeral_cleanups();
        if remaining > 0 {
            let mut meta = BTreeMap::new();
            meta.insert("remaining".to_string(), remaining.to_string());
            let _ = self
                .evidence
                .logger()
                .log(None, "ephemeral_cleanup_pending", meta);
        }

        rpc_result.map_err(ServiceError::Io)
    }

    fn handle_plugin_host_call(
        &self,
        method: &str,
        params: serde_json::Value,
        opened_sources: &mut HashMap<String, SourceId>,
        deadline: std::time::Instant,
    ) -> Result<serde_json::Value, String> {
        if Instant::now() >= deadline {
            return Err(format!("host callback '{method}' deadline exceeded"));
        }
        match method {
            "host.sqlite.query" => self.host_sqlite_query(params, opened_sources, deadline),
            "host.blob.decode" => Self::host_blob_decode(params, deadline),
            "host.timestamp.decode" => Self::host_timestamp_decode(params, deadline),
            other => Err(format!("unsupported host method: {other}")),
        }
    }

    fn host_sqlite_query(
        &self,
        params: serde_json::Value,
        opened_sources: &mut HashMap<String, SourceId>,
        deadline: std::time::Instant,
    ) -> Result<serde_json::Value, String> {
        if Instant::now() >= deadline {
            return Err("host.sqlite.query deadline exceeded before open".to_string());
        }
        let db_path = params
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "host.sqlite.query requires string 'path'".to_string())?;
        let sql = params
            .get("sql")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "host.sqlite.query requires string 'sql'".to_string())?;
        let limit = params
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(5_000)
            .clamp(1, 50_000) as u32;
        let max_blob_bytes = params
            .get("max_blob_bytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(65_536)
            .min(1024 * 1024) as usize;
        let sqlcipher_val = params.get("sqlcipher").filter(|v| !v.is_null()).cloned();
        let cache_key = match &sqlcipher_val {
            Some(sc) => format!("{db_path}::sc::{sc}"),
            None => db_path.to_string(),
        };

        let source_id = if let Some(existing) = opened_sources.get(&cache_key) {
            existing.clone()
        } else {
            let mode = OpenMode::WorkingCopy { copy_dir: None };
            let info = if let Some(sc_val) = sqlcipher_val {
                let sc_params: SqlCipherParams = serde_json::from_value(sc_val)
                    .map_err(|e| format!("invalid sqlcipher params: {e}"))?;
                if sc_params
                    .kdf_iter
                    .is_some_and(|iter| iter == 0 || iter > MAX_PLUGIN_KDF_ITER)
                {
                    return Err(format!(
                        "plugin sqlcipher kdf_iter must be between 1 and {MAX_PLUGIN_KDF_ITER}"
                    ));
                }
                self.open_ephemeral_sqlcipher_with_deadline(db_path, mode, sc_params, Some(deadline))
                    .map_err(|e| e.to_string())?
            } else {
                // R2-02: Lightweight 16-byte SQLite header pre-check before copying/parsing
                // so a plugin cannot force full JSON/plist/text parsing of a large non-SQLite file.
                let mut magic = [0u8; 16];
                let mut probe = File::open(db_path)
                    .map_err(|e| format!("failed to open '{db_path}': {e}"))?;
                probe.read_exact(&mut magic).map_err(|_| {
                    format!("target '{db_path}' is too small to be a SQLite database")
                })?;
                if &magic != b"SQLite format 3\0" {
                    return Err(format!(
                        "target '{db_path}' does not have a valid SQLite header"
                    ));
                }
                self.open_ephemeral_sqlite_with_deadline(db_path, mode, Some(deadline))
                    .map_err(|e| e.to_string())?
            };
            opened_sources.insert(cache_key, info.id.clone());
            info.id
        };

        if Instant::now() >= deadline {
            return Err("host.sqlite.query deadline exceeded before query".to_string());
        }
        let source = self.get_source(&source_id).map_err(|e| e.to_string())?;
        let backend = read_lock(&source.backend, "backend").map_err(|e| e.to_string())?;
        let result = match &*backend {
            Backend::Sqlite(sqlite) => sqlite
                .execute_readonly_sql_with_options(sql, limit, max_blob_bytes, Some(deadline))
                .map_err(|e| e.to_string())?,
            _ => {
                return Err(format!(
                    "target '{db_path}' was not opened as a SQLite database"
                ))
            }
        };
        serde_json::to_value(&result).map_err(|e| format!("serialize query result: {e}"))
    }

    fn host_blob_decode(
        params: serde_json::Value,
        deadline: std::time::Instant,
    ) -> Result<serde_json::Value, String> {
        if Instant::now() >= deadline {
            return Err("host.blob.decode deadline exceeded".to_string());
        }
        let hex = params
            .get("hex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "host.blob.decode requires string 'hex'".to_string())?;
        if hex.len() > 32 * 1024 * 1024 {
            return Err("host.blob.decode hex input exceeds 32 MiB limit".to_string());
        }
        let max_depth = params
            .get("max_depth")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(4)
            .clamp(1, 8) as usize;
        let bytes = decode_hex_str(hex)?;
        if Instant::now() >= deadline {
            return Err("host.blob.decode deadline exceeded".to_string());
        }
        let nodes = decode_blob_chain(&bytes, max_depth);
        serde_json::to_value(&nodes).map_err(|e| format!("serialize decode nodes: {e}"))
    }

    fn host_timestamp_decode(
        params: serde_json::Value,
        deadline: std::time::Instant,
    ) -> Result<serde_json::Value, String> {
        if Instant::now() >= deadline {
            return Err("host.timestamp.decode deadline exceeded".to_string());
        }
        let tz_offset = params
            .get("tz_offset_secs")
            .and_then(serde_json::Value::as_i64)
            .map(|v| v as i32)
            .unwrap_or(TS_DEFAULT_TZ_OFFSET_SECS);
        let field_hint = params.get("field_hint").and_then(serde_json::Value::as_str);
        let format_hint = params
            .get("format_hint")
            .and_then(serde_json::Value::as_str);
        let epoch_str = params.get("epoch").and_then(serde_json::Value::as_str);
        let val = params
            .get("value")
            .ok_or_else(|| "host.timestamp.decode requires 'value'".to_string())?;

        if let Some(s) = val.as_str() {
            if let Some(cand) = decode_uuid_timestamp(s, tz_offset) {
                return serde_json::to_value(serde_json::json!({ "candidates": [cand] }))
                    .map_err(|e| e.to_string());
            }
            return Err("string value is not a supported UUIDv1/v7 timestamp".to_string());
        }

        if let Some(ep_name) = epoch_str {
            let epoch: TimestampEpoch = ep_name
                .parse()
                .map_err(|e: String| format!("invalid timestamp epoch '{ep_name}': {e}"))?;
            let decoded = if let Some(i) = val.as_i64() {
                ts_decode_i64(i, epoch, tz_offset)
            } else if let Some(f) = val.as_f64() {
                ts_decode_f64(f, epoch, tz_offset)
            } else {
                None
            };
            return serde_json::to_value(serde_json::json!({ "decoded": decoded }))
                .map_err(|e| e.to_string());
        }

        let candidates = if let Some(i) = val.as_i64() {
            ts_interpret_i64(i, field_hint, format_hint, tz_offset)
        } else if let Some(f) = val.as_f64() {
            ts_interpret_f64(f, field_hint, format_hint, tz_offset)
        } else {
            Vec::new()
        };
        serde_json::to_value(serde_json::json!({ "candidates": candidates }))
            .map_err(|e| e.to_string())
    }

    fn get_source(&self, source_id: &SourceId) -> Result<Arc<SourceEntry>, ServiceError> {
        let map = read_lock(&self.sources, "sources")?;
        map.get(source_id).cloned().ok_or_else(|| {
            ServiceError::NotFound(format!("evidence source is not open: {source_id}"))
        })
    }

    fn get_query(&self, query_id: &QueryId) -> Result<Arc<QueryEntry>, ServiceError> {
        let mut store = mutex_lock(&self.queries, "queries")?;
        store
            .get(query_id)
            .ok_or_else(|| ServiceError::NotFound(format!("query not found: {query_id}")))
    }

    fn build_info(&self, entry: &SourceEntry) -> Result<SourceInfo, ServiceError> {
        let hash_state = self.evidence.hash_status(&entry.source_id)?;
        let sha256 = match &hash_state {
            HashState::Ready { sha256 } => Some(sha256.clone()),
            _ => None,
        };
        let view_mode = read_lock(&entry.view_mode, "view_mode")?.clone();
        let supports_wal_views = entry.format == "sqlite";
        Ok(SourceInfo {
            id: entry.source_id.clone(),
            path: entry.original_path.display().to_string(),
            name: entry.name.clone(),
            size_bytes: entry.size_bytes,
            mtime_unix_ms: entry
                .mtime_unix_nanos
                .and_then(|nanos| i64::try_from(nanos / 1_000_000).ok()),
            sha256,
            hash_state,
            format: entry.format.clone(),
            view_mode,
            read_only: true,
            working_copy_dir: entry
                .working_copy_dir
                .as_ref()
                .map(|dir| dir.display().to_string()),
            capabilities: Capabilities {
                read_only: true,
                can_write: false,
                supports_wal_views,
                supports_sqlcipher: forensic_db_format_sqlite::SQLCIPHER_ENABLED,
            },
            detection: Some(entry.detection.clone()),
            parser_capabilities: Some(entry.parser_capabilities.clone()),
        })
    }

    fn register_blobs(&self, source_id: &SourceId, rows: &[RowData]) -> Result<(), ServiceError> {
        let mut registry = mutex_lock(&self.blobs, "blobs")?;
        for row in rows {
            for value in &row.values {
                if let CellValue::BlobRef { id, .. } = value {
                    registry.insert(id.clone(), source_id.clone());
                }
            }
        }
        Ok(())
    }

    fn find_blob_source(&self, blob_id: &BlobRefId) -> Result<Arc<SourceEntry>, ServiceError> {
        let source_id = {
            let registry = mutex_lock(&self.blobs, "blobs")?;
            registry.get(blob_id).cloned()
        }
        .ok_or_else(|| ServiceError::NotFound(format!("blob reference not found: {blob_id}")))?;
        self.get_source(&source_id)
    }

    fn target_source_id(&self, target: &RawTarget) -> Result<SourceId, ServiceError> {
        match target {
            RawTarget::SourceMain(source_id) | RawTarget::SourceWal(source_id) => {
                Ok(source_id.clone())
            }
            RawTarget::Blob(blob_id) => Ok(self.find_blob_source(blob_id)?.source_id.clone()),
        }
    }

    fn read_blob_bytes_bounded(
        &self,
        blob_id: &BlobRefId,
        max_bytes: u64,
    ) -> Result<Vec<u8>, ServiceError> {
        let source = self.find_blob_source(blob_id)?;
        read_blob_bytes_bounded(&source, blob_id, max_bytes, None)
    }

    fn read_blob_bytes(&self, blob_id: &BlobRefId) -> Result<Vec<u8>, ServiceError> {
        self.read_blob_bytes_bounded(blob_id, MAX_BLOB_SEARCH_BYTES)
    }
}

fn read_blob_bytes_bounded(
    source: &SourceEntry,
    blob_id: &BlobRefId,
    max_bytes: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, ServiceError> {
    let backend = read_lock(&source.backend, "backend")?;
    match &*backend {
        Backend::Sqlite(sqlite) => {
            let size = sqlite.blob_size(blob_id)?;
            if size > max_bytes {
                return Err(ServiceError::InvalidArgument(format!(
                    "blob size ({size} B) exceeds maximum allowed limit ({max_bytes} B)"
                )));
            }
            let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            let mut offset = 0u64;
            while offset < size {
                if cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
                    return Err(ServiceError::Cancelled("blob read cancelled".to_string()));
                }
                let remaining = usize::try_from(size - offset).unwrap_or(usize::MAX);
                let want = remaining.min(MAX_RAW_READ_BYTES);
                let chunk = sqlite.read_blob(blob_id, offset, want)?;
                if chunk.is_empty() {
                    break;
                }
                offset = offset.saturating_add(chunk.len() as u64);
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        }
        _ => Err(ServiceError::NotFound(format!(
            "blob reference not found: {blob_id}"
        ))),
    }
}

impl CoreService {
    fn open_with_deadline(
        &self,
        path: &str,
        mode: OpenMode,
        deadline: Option<Instant>,
    ) -> Result<SourceInfo, ServiceError> {
        if path.trim().is_empty() {
            return Err(ServiceError::InvalidArgument(
                "evidence path must not be empty".to_string(),
            ));
        }
        let original_path = PathBuf::from(path);
        let prepared =
            self.evidence
                .open_evidence_with_deadline(&original_path, mode.clone(), deadline)?;
        let source_id = prepared.source_id.clone();

        let detection = match detect_file(&prepared.open_path) {
            Ok(det) => det,
            Err(error) => {
                let _ = self.evidence.close_evidence_fast(&source_id);
                return Err(ServiceError::Io(format!(
                    "failed to detect evidence format {}: {error}",
                    prepared.open_path.display()
                )));
            }
        };
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            let _ = self.evidence.close_evidence_fast(&source_id);
            return Err(ServiceError::Cancelled(
                "open timed out after format detection".to_string(),
            ));
        }

        let built = match detection.format_id.as_str() {
            "sqlite3" => {
                let view_mode = match prepared.mode {
                    OpenMode::WorkingCopy { .. } => ViewMode::MainWithWal,
                    OpenMode::ZeroCopyImmutable => ViewMode::MainOnly,
                };
                SqliteSource::open(
                    source_id.clone(),
                    prepared.open_path.clone(),
                    view_mode.clone(),
                )
                .map(|sqlite| {
                    let caps = ParserCapabilities {
                        supports_tables: true,
                        supports_tree: false,
                        supports_kv: false,
                        supports_sql_query: true,
                        supports_page_access: true,
                        supports_deleted_recovery: true,
                        supports_wal: true,
                        supports_encryption: true,
                        supports_timestamp_hints: true,
                    };
                    (Backend::Sqlite(sqlite), view_mode, "sqlite".to_string(), caps)
                })
            }
            "bplist00" | "xml_plist" => parse_plist_file(&prepared.open_path).map(|tree| {
                let rows = flatten_plist_rows(&tree);
                let caps = ParserCapabilities {
                    supports_tables: true,
                    supports_tree: true,
                    supports_timestamp_hints: true,
                    ..ParserCapabilities::default()
                };
                (
                    Backend::Plist { tree, rows },
                    ViewMode::MainWithWal,
                    "plist".to_string(),
                    caps,
                )
            }),
            "json" => match parse_json_tree(&prepared.open_path) {
                Ok(tree) => {
                    let rows = flatten_json_rows(&tree);
                    let caps = ParserCapabilities {
                        supports_tables: true,
                        supports_tree: true,
                        supports_timestamp_hints: true,
                        ..ParserCapabilities::default()
                    };
                    Ok((
                        Backend::Json { tree, rows },
                        ViewMode::MainWithWal,
                        "json".to_string(),
                        caps,
                    ))
                }
                Err(_) => Ok((
                    Backend::Raw,
                    ViewMode::MainWithWal,
                    "raw".to_string(),
                    ParserCapabilities::default(),
                )),
            },
            "xml" | "text_log" => {
                let is_db_ext = original_path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| {
                        matches!(
                            ext.to_ascii_lowercase().as_str(),
                            "db" | "sqlite" | "sqlite3"
                        )
                    })
                    .unwrap_or(false);
                if detection.format_id == "text_log" && is_db_ext {
                    Ok((
                        Backend::Raw,
                        ViewMode::MainWithWal,
                        "unknown-or-encrypted".to_string(),
                        ParserCapabilities {
                            supports_encryption: true,
                            ..ParserCapabilities::default()
                        },
                    ))
                } else {
                    match read_text_lines(&prepared.open_path) {
                        Ok(rows) => {
                            let label = if detection.format_id == "xml" {
                                "XML 文本".to_string()
                            } else {
                                "文本 / 日志".to_string()
                            };
                            let caps = ParserCapabilities {
                                supports_tables: true,
                                supports_timestamp_hints: true,
                                ..ParserCapabilities::default()
                            };
                            Ok((
                                Backend::Text { label, rows },
                                ViewMode::MainWithWal,
                                detection.format_id.clone(),
                                caps,
                            ))
                        }
                        Err(_) => Ok((
                            Backend::Raw,
                            ViewMode::MainWithWal,
                            "raw".to_string(),
                            ParserCapabilities::default(),
                        )),
                    }
                }
            }
            "leveldb" => match parse_sstable_file(&prepared.open_path) {
                Ok(entries) => {
                    let rows = leveldb_entries_to_rows(&entries);
                    let caps = ParserCapabilities {
                        supports_tables: true,
                        supports_kv: true,
                        supports_page_access: true,
                        supports_deleted_recovery: true,
                        supports_timestamp_hints: true,
                        ..ParserCapabilities::default()
                    };
                    Ok((
                        Backend::LevelDb { rows },
                        ViewMode::MainWithWal,
                        "leveldb".to_string(),
                        caps,
                    ))
                }
                Err(_) => Ok((
                    Backend::Raw,
                    ViewMode::MainWithWal,
                    "raw".to_string(),
                    ParserCapabilities::default(),
                )),
            },
            "mmkv" if detection.encryption.is_none() => match parse_mmkv_file(&prepared.open_path) {
                Ok(recs) => {
                    let rows = mmkv_records_to_rows(&recs);
                    let caps = ParserCapabilities {
                        supports_tables: true,
                        supports_kv: true,
                        supports_page_access: true,
                        supports_deleted_recovery: true,
                        supports_encryption: true,
                        supports_timestamp_hints: true,
                        ..ParserCapabilities::default()
                    };
                    Ok((
                        Backend::Mmkv { rows },
                        ViewMode::MainWithWal,
                        "mmkv".to_string(),
                        caps,
                    ))
                }
                Err(_) => Ok((
                    Backend::Raw,
                    ViewMode::MainWithWal,
                    "raw".to_string(),
                    ParserCapabilities::default(),
                )),
            },
            "sqlcipher_suspected" => Ok((
                Backend::Raw,
                ViewMode::MainWithWal,
                "unknown-or-encrypted".to_string(),
                ParserCapabilities {
                    supports_encryption: true,
                    ..ParserCapabilities::default()
                },
            )),
            _ => {
                let extension = original_path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(str::to_ascii_lowercase);
                let format = match extension.as_deref() {
                    Some("db" | "sqlite" | "sqlite3") => "unknown-or-encrypted",
                    _ => "raw",
                };
                Ok((
                    Backend::Raw,
                    ViewMode::MainWithWal,
                    format.to_string(),
                    ParserCapabilities::default(),
                ))
            }
        };

        let (backend, view_mode, format, parser_capabilities) = match built {
            Ok(value) => value,
            Err(error) => {
                let _ = self.evidence.close_evidence_fast(&source_id);
                return Err(error);
            }
        };
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            let _ = self.evidence.close_evidence_fast(&source_id);
            return Err(ServiceError::Cancelled(
                "open timed out after backend initialization".to_string(),
            ));
        }

        let name = original_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| original_path.display().to_string());
        let wal_path = companion_path(&prepared.open_path, "-wal");
        let entry = Arc::new(SourceEntry {
            source_id: source_id.clone(),
            original_path: prepared.original_path.clone(),
            open_path: prepared.open_path.clone(),
            wal_path,
            name,
            size_bytes: prepared.size_bytes,
            mtime_unix_nanos: prepared.mtime_unix_nanos,
            format,
            detection,
            parser_capabilities,
            mode,
            working_copy_dir: prepared.working_copy_dir.clone(),
            closing_cancel: Arc::new(AtomicBool::new(false)),
            sqlcipher_params: None,
            view_mode: RwLock::new(view_mode),
            backend: RwLock::new(backend),
        });

        {
            let mut map = write_lock(&self.sources, "sources")?;
            map.insert(source_id, entry.clone());
        }
        self.build_info(&entry)
    }

    fn open_ephemeral_sqlite_with_deadline(
        &self,
        path: &str,
        mode: OpenMode,
        deadline: Option<Instant>,
    ) -> Result<SourceInfo, ServiceError> {
        let original_path = PathBuf::from(path);
        let prepared = self.evidence.open_evidence_ephemeral_with_deadline(
            &original_path,
            mode.clone(),
            deadline,
        )?;
        let source_id = prepared.source_id.clone();
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            let _ = self.evidence.close_evidence_fast(&source_id);
            return Err(ServiceError::Cancelled(
                "ephemeral sqlite open timed out before connection".to_string(),
            ));
        }
        let view_mode = match prepared.mode {
            OpenMode::WorkingCopy { .. } => ViewMode::MainWithWal,
            OpenMode::ZeroCopyImmutable => ViewMode::MainOnly,
        };
        let sqlite = match SqliteSource::open(
            source_id.clone(),
            prepared.open_path.clone(),
            view_mode.clone(),
        ) {
            Ok(s) => s,
            Err(err) => {
                let _ = self.evidence.close_evidence_fast(&source_id);
                return Err(err);
            }
        };
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            drop(sqlite);
            let _ = self.evidence.close_evidence_fast(&source_id);
            return Err(ServiceError::Cancelled(
                "ephemeral sqlite open timed out after connection".to_string(),
            ));
        }
        let detection = detect_file(&prepared.open_path)
            .unwrap_or_else(|_| forensic_db_format_detect::detect_bytes(&[], &[], 0, false, false));
        let name = original_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| original_path.display().to_string());
        let wal_path = companion_path(&prepared.open_path, "-wal");
        let entry = Arc::new(SourceEntry {
            source_id: source_id.clone(),
            original_path: prepared.original_path.clone(),
            open_path: prepared.open_path.clone(),
            wal_path,
            name,
            size_bytes: prepared.size_bytes,
            mtime_unix_nanos: prepared.mtime_unix_nanos,
            format: "sqlite".to_string(),
            detection,
            parser_capabilities: ParserCapabilities {
                supports_tables: true,
                supports_sql_query: true,
                supports_page_access: true,
                supports_wal: true,
                supports_timestamp_hints: true,
                ..ParserCapabilities::default()
            },
            mode,
            working_copy_dir: prepared.working_copy_dir.clone(),
            closing_cancel: Arc::new(AtomicBool::new(false)),
            sqlcipher_params: None,
            view_mode: RwLock::new(view_mode),
            backend: RwLock::new(Backend::Sqlite(sqlite)),
        });
        {
            let mut map = write_lock(&self.sources, "sources")?;
            map.insert(source_id, entry.clone());
        }
        self.build_info(&entry)
    }

    fn open_ephemeral_sqlcipher_with_deadline(
        &self,
        path: &str,
        mode: OpenMode,
        params: SqlCipherParams,
        deadline: Option<Instant>,
    ) -> Result<SourceInfo, ServiceError> {
        self.open_sqlcipher_internal(path, mode, params, deadline, true)
    }

    fn open_sqlcipher_with_deadline(
        &self,
        path: &str,
        mode: OpenMode,
        params: SqlCipherParams,
        deadline: Option<Instant>,
    ) -> Result<SourceInfo, ServiceError> {
        self.open_sqlcipher_internal(path, mode, params, deadline, false)
    }

    fn open_sqlcipher_internal(
        &self,
        path: &str,
        mode: OpenMode,
        params: SqlCipherParams,
        deadline: Option<Instant>,
        ephemeral: bool,
    ) -> Result<SourceInfo, ServiceError> {
        let original_path = PathBuf::from(path);
        let prepared = if ephemeral {
            self.evidence.open_evidence_ephemeral_with_deadline(
                &original_path,
                mode.clone(),
                deadline,
            )?
        } else {
            self.evidence
                .open_evidence_with_deadline(&original_path, mode.clone(), deadline)?
        };
        let source_id = prepared.source_id.clone();
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            let _ = self.evidence.close_evidence_fast(&source_id);
            return Err(ServiceError::Cancelled(
                "sqlcipher open timed out before decryption".to_string(),
            ));
        }
        let view_mode = match prepared.mode {
            OpenMode::WorkingCopy { .. } => ViewMode::MainWithWal,
            OpenMode::ZeroCopyImmutable => ViewMode::MainOnly,
        };
        let sqlite = match SqliteSource::open_sqlcipher(
            source_id.clone(),
            prepared.open_path.clone(),
            view_mode.clone(),
            &params,
        ) {
            Ok(s) => s,
            Err(err) => {
                let _ = self.evidence.close_evidence_fast(&source_id);
                return Err(err);
            }
        };
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            drop(sqlite);
            let _ = self.evidence.close_evidence_fast(&source_id);
            return Err(ServiceError::Cancelled(
                "sqlcipher open timed out after decryption".to_string(),
            ));
        }
        let detection = detect_file(&prepared.open_path)
            .unwrap_or_else(|_| forensic_db_format_detect::detect_bytes(&[], &[], 0, false, false));
        let name = original_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| original_path.display().to_string());
        let wal_path = companion_path(&prepared.open_path, "-wal");
        let entry = Arc::new(SourceEntry {
            source_id: source_id.clone(),
            original_path: prepared.original_path.clone(),
            open_path: prepared.open_path.clone(),
            wal_path,
            name,
            size_bytes: prepared.size_bytes,
            mtime_unix_nanos: prepared.mtime_unix_nanos,
            format: "sqlite".to_string(),
            detection,
            parser_capabilities: ParserCapabilities {
                supports_tables: true,
                supports_sql_query: true,
                supports_page_access: true,
                supports_wal: true,
                supports_encryption: true,
                supports_timestamp_hints: true,
                ..ParserCapabilities::default()
            },
            mode,
            working_copy_dir: prepared.working_copy_dir.clone(),
            closing_cancel: Arc::new(AtomicBool::new(false)),
            sqlcipher_params: Some(params.clone()),
            view_mode: RwLock::new(view_mode),
            backend: RwLock::new(Backend::Sqlite(sqlite)),
        });
        {
            let mut map = write_lock(&self.sources, "sources")?;
            map.insert(source_id, entry.clone());
        }
        self.build_info(&entry)
    }
}

impl Service for CoreService {
    fn open(&self, path: &str, mode: OpenMode) -> Result<SourceInfo, ServiceError> {
        self.open_with_deadline(path, mode, None)
    }

    fn close(&self, source_id: &SourceId) -> Result<(), ServiceError> {
        let _report = self.close_with_report(source_id)?;
        Ok(())
    }

    fn verify(&self, source_id: &SourceId) -> Result<VerifyReport, ServiceError> {
        self.evidence.verify_original(source_id, true)
    }

    fn hash_status(&self, source_id: &SourceId) -> Result<HashState, ServiceError> {
        self.evidence.hash_status(source_id)
    }

    fn list_sources(&self) -> Result<Vec<SourceInfo>, ServiceError> {
        let entries: Vec<Arc<SourceEntry>> = {
            let map = read_lock(&self.sources, "sources")?;
            map.values().cloned().collect()
        };
        let mut infos = Vec::with_capacity(entries.len());
        for entry in entries {
            infos.push(self.build_info(&entry)?);
        }
        infos.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(infos)
    }

    fn list_datasets(&self, source_id: &SourceId) -> Result<Vec<DatasetSummary>, ServiceError> {
        let source = self.get_source(source_id)?;
        let backend = read_lock(&source.backend, "backend")?;
        match &*backend {
            Backend::Sqlite(sqlite) => sqlite.list_datasets(),
            Backend::Plist { rows, .. } => Ok(vec![DatasetSummary {
                id: DatasetId::new(PLIST_DATASET_ID),
                source_id: source_id.clone(),
                name: PLIST_DATASET_ID.to_string(),
                kind: DatasetKind::PlistRoot,
                row_count_estimate: Some(rows.len() as u64),
            }]),
            Backend::Json { rows, .. } => Ok(vec![json_dataset_summary(source_id, rows.len() as u64)]),
            Backend::Text { label, rows } => {
                Ok(vec![text_dataset_summary(source_id, label, rows.len() as u64)])
            }
            Backend::LevelDb { rows } => {
                Ok(vec![leveldb_dataset_summary(source_id, rows.len() as u64)])
            }
            Backend::Mmkv { rows } => {
                Ok(vec![mmkv_dataset_summary(source_id, rows.len() as u64)])
            }
            Backend::Raw => Ok(vec![DatasetSummary {
                id: DatasetId::new(RAW_DATASET_ID),
                source_id: source_id.clone(),
                name: RAW_DATASET_ID.to_string(),
                kind: DatasetKind::RawHex,
                row_count_estimate: None,
            }]),
        }
    }

    fn schema(
        &self,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<DatasetSchema, ServiceError> {
        let source = self.get_source(source_id)?;
        let backend = read_lock(&source.backend, "backend")?;
        match &*backend {
            Backend::Sqlite(sqlite) => sqlite.schema(dataset_id),
            Backend::Plist { .. } => {
                if dataset_id.as_str() != PLIST_DATASET_ID {
                    return Err(ServiceError::NotFound(format!(
                        "dataset not found: {dataset_id}"
                    )));
                }
                Ok(DatasetSchema {
                    source_id: source_id.clone(),
                    dataset_id: dataset_id.clone(),
                    fields: plist_fields(),
                    rowid_column: None,
                    primary_key: Vec::new(),
                })
            }
            Backend::Json { .. } => Ok(json_dataset_schema(source_id)),
            Backend::Text { .. } => Ok(text_dataset_schema(source_id)),
            Backend::LevelDb { .. } => Ok(leveldb_dataset_schema(source_id)),
            Backend::Mmkv { .. } => Ok(mmkv_dataset_schema(source_id)),
            Backend::Raw => {
                if dataset_id.as_str() != RAW_DATASET_ID {
                    return Err(ServiceError::NotFound(format!(
                        "dataset not found: {dataset_id}"
                    )));
                }
                Ok(DatasetSchema {
                    source_id: source_id.clone(),
                    dataset_id: dataset_id.clone(),
                    fields: raw_fields(),
                    rowid_column: None,
                    primary_key: Vec::new(),
                })
            }
        }
    }

    fn get_tree(
        &self,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<TreeNode, ServiceError> {
        let source = self.get_source(source_id)?;
        let backend = read_lock(&source.backend, "backend")?;
        match &*backend {
            Backend::Plist { tree, .. } => {
                if dataset_id.as_str() != PLIST_DATASET_ID {
                    return Err(ServiceError::NotFound(format!(
                        "dataset not found: {dataset_id}"
                    )));
                }
                Ok(tree.clone())
            }
            Backend::Json { tree, .. } => Ok(tree.clone()),
            Backend::Raw => {
                if dataset_id.as_str() != RAW_DATASET_ID {
                    return Err(ServiceError::NotFound(format!(
                        "dataset not found: {dataset_id}"
                    )));
                }
                let len = optional_file_len(&source.open_path)?;
                Ok(TreeNode {
                    key: RAW_DATASET_ID.to_string(),
                    value_type: "RawHex".to_string(),
                    display_value: format!("{len} bytes"),
                    raw_value: None,
                    children: Vec::new(),
                })
            }
            Backend::Text { .. }
            | Backend::LevelDb { .. }
            | Backend::Mmkv { .. }
            | Backend::Sqlite(_) => Err(ServiceError::Unsupported(
                "tree view is only available for plist, json and raw sources".to_string(),
            )),
        }
    }

    fn set_view_mode(
        &self,
        source_id: &SourceId,
        mode: ViewMode,
    ) -> Result<SourceInfo, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "view mode switching is only supported for SQLite sources".to_string(),
            ));
        }
        if matches!(source.mode, OpenMode::ZeroCopyImmutable) && mode == ViewMode::MainWithWal {
            return Err(ServiceError::Unsupported(
                "zero-copy immutable sources only support the main-only view".to_string(),
            ));
        }
        let old_mode = read_lock(&source.view_mode, "view_mode")?.clone();
        let new_sqlite = SqliteSource::open(
            source.source_id.clone(),
            source.open_path.clone(),
            mode.clone(),
        )?;
        {
            let mut backend = write_lock(&source.backend, "backend")?;
            *backend = Backend::Sqlite(new_sqlite);
        }
        {
            let mut view_mode = write_lock(&source.view_mode, "view_mode")?;
            *view_mode = mode.clone();
        }
        let mut meta = BTreeMap::new();
        meta.insert("from".to_string(), view_mode_label(&old_mode).to_string());
        meta.insert("to".to_string(), view_mode_label(&mode).to_string());
        self.evidence
            .logger()
            .log(Some(source_id.clone()), "view_mode", meta)?;
        self.build_info(&source)
    }

    fn query(&self, request: QueryRequest) -> Result<QueryId, ServiceError> {
        let source = self.get_source(&request.source_id)?;
        let schema = self.schema(&request.source_id, &request.dataset_id)?;
        let query_filter = match request.filter.as_deref() {
            Some(raw_filter) if !raw_filter.trim().is_empty() => {
                let tz_offset_secs = request
                    .tz_offset_secs
                    .unwrap_or(DEFAULT_TZ_OFFSET_SECS);
                let (expr, validation) =
                    forensic_db_filter::validate_filter(raw_filter, &schema);
                let Some(expr) = expr else {
                    let details = validation
                        .diagnostics
                        .iter()
                        .map(|diagnostic| {
                            format!(
                                "{} (span {}..{})",
                                diagnostic.message, diagnostic.span_start, diagnostic.span_end
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ");
                    let details = if details.is_empty() {
                        "filter expression is invalid".to_string()
                    } else {
                        details
                    };
                    return Err(ServiceError::InvalidArgument(format!(
                        "invalid filter: {details}"
                    )));
                };
                let pushdown = if source.format == "sqlite" {
                    compile_sqlite_where(&expr, &schema, tz_offset_secs)
                } else {
                    None
                };
                let mut meta = BTreeMap::new();
                meta.insert("expr".to_string(), raw_filter.to_string());
                meta.insert("pushdown".to_string(), pushdown.is_some().to_string());
                meta.insert("tz_offset_secs".to_string(), tz_offset_secs.to_string());
                self.evidence
                    .logger()
                    .log(Some(request.source_id.clone()), "filter", meta)?;
                Some(QueryFilter {
                    raw: raw_filter.to_string(),
                    expr,
                    schema,
                    tz_offset_secs,
                    pushdown,
                })
            }
            _ => None,
        };
        let query_id = generate_query_id();
        let entry = Arc::new(QueryEntry {
            source_id: request.source_id,
            dataset_id: request.dataset_id,
            sort: request.sort,
            cancel: Arc::new(AtomicBool::new(false)),
            filter: query_filter,
        });
        let mut store = mutex_lock(&self.queries, "queries")?;
        store.insert(query_id.clone(), entry);
        Ok(query_id)
    }

    fn fetch(
        &self,
        query_id: &QueryId,
        cursor: Option<String>,
        n: u32,
    ) -> Result<PageResult<RowData>, ServiceError> {
        if n == 0 {
            return Err(ServiceError::InvalidArgument(
                "limit must be greater than zero".to_string(),
            ));
        }
        let query = self.get_query(query_id)?;
        if query.cancel.load(AtomicOrdering::Relaxed) {
            return Err(ServiceError::Cancelled("query cancelled".to_string()));
        }
        let source = self.get_source(&query.source_id)?;
        let backend = read_lock(&source.backend, "backend")?;
        let limit = n as usize;
        let page = match &*backend {
            Backend::Sqlite(sqlite) => match &query.filter {
                Some(filter) => match &filter.pushdown {
                    Some(compiled_where) => sqlite.fetch_page(
                        &query.dataset_id,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                        Some(query.cancel.clone()),
                        Some(compiled_where),
                    )?,
                    None => stream_filter_sqlite_page(
                        sqlite,
                        &query.dataset_id,
                        filter,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                        Some(query.cancel.clone()),
                    )?,
                },
                None => sqlite.fetch_page(
                    &query.dataset_id,
                    cursor.as_deref(),
                    limit,
                    &query.sort,
                    Some(query.cancel.clone()),
                    None,
                )?,
            },
            Backend::Plist { rows, .. } | Backend::Json { rows, .. } => match &query.filter {
                Some(filter) => fetch_filtered_in_memory(
                    rows,
                    filter,
                    cursor.as_deref(),
                    limit,
                    &query.sort,
                    Some(&query.cancel),
                    Some(&source.closing_cancel),
                )?,
                None => fetch_in_memory_rows(
                    rows,
                    &plist_fields(),
                    cursor.as_deref(),
                    limit,
                    &query.sort,
                )?,
            },
            Backend::Text { rows, .. } => {
                let text_schema = text_dataset_schema(&query.source_id);
                match &query.filter {
                    Some(filter) => fetch_filtered_in_memory(
                        rows,
                        filter,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                        Some(&query.cancel),
                        Some(&source.closing_cancel),
                    )?,
                    None => fetch_in_memory_rows(
                        rows,
                        &text_schema.fields,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                    )?,
                }
            }
            Backend::LevelDb { rows } => {
                let schema = leveldb_dataset_schema(&query.source_id);
                match &query.filter {
                    Some(filter) => fetch_filtered_in_memory(
                        rows,
                        filter,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                        Some(&query.cancel),
                        Some(&source.closing_cancel),
                    )?,
                    None => fetch_in_memory_rows(
                        rows,
                        &schema.fields,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                    )?,
                }
            }
            Backend::Mmkv { rows } => {
                let schema = mmkv_dataset_schema(&query.source_id);
                match &query.filter {
                    Some(filter) => fetch_filtered_in_memory(
                        rows,
                        filter,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                        Some(&query.cancel),
                        Some(&source.closing_cancel),
                    )?,
                    None => fetch_in_memory_rows(
                        rows,
                        &schema.fields,
                        cursor.as_deref(),
                        limit,
                        &query.sort,
                    )?,
                }
            }
            Backend::Raw => match &query.filter {
                Some(filter) => fetch_filtered_in_memory(
                    &[],
                    filter,
                    cursor.as_deref(),
                    limit,
                    &query.sort,
                    Some(&query.cancel),
                    Some(&source.closing_cancel),
                )?,
                None => fetch_in_memory_rows(
                    &[],
                    &raw_fields(),
                    cursor.as_deref(),
                    limit,
                    &query.sort,
                )?,
            },
        };
        drop(backend);
        self.register_blobs(&query.source_id, &page.rows)?;
        Ok(page)
    }

    fn count(&self, query_id: &QueryId) -> Result<CountResult, ServiceError> {
        let query = self.get_query(query_id)?;
        if query.cancel.load(AtomicOrdering::Relaxed) {
            return Err(ServiceError::Cancelled("query cancelled".to_string()));
        }
        let source = self.get_source(&query.source_id)?;
        let backend = read_lock(&source.backend, "backend")?;
        match &*backend {
            Backend::Sqlite(sqlite) => match &query.filter {
                Some(filter) => match &filter.pushdown {
                    Some(compiled_where) => sqlite.count_rows(
                        &query.dataset_id,
                        Some(query.cancel.clone()),
                        Some(compiled_where),
                    ),
                    None => stream_count_sqlite_rows(
                        sqlite,
                        &query.dataset_id,
                        filter,
                        Some(query.cancel.clone()),
                    ),
                },
                None => sqlite.count_rows(
                    &query.dataset_id,
                    Some(query.cancel.clone()),
                    None,
                ),
            },
            Backend::Plist { rows, .. }
            | Backend::Json { rows, .. }
            | Backend::Text { rows, .. }
            | Backend::LevelDb { rows }
            | Backend::Mmkv { rows } => match &query.filter {
                Some(filter) => {
                    let (matched, _) = filter_rows(
                        rows,
                        &filter.schema,
                        &filter.expr,
                        filter.tz_offset_secs,
                        Some(&query.cancel),
                        Some(&source.closing_cancel),
                    )?;
                    Ok(exact_count(matched.len()))
                }
                None => Ok(exact_count(rows.len())),
            },
            Backend::Raw => Ok(exact_count(0)),
        }
    }

    fn cancel_query(&self, query_id: &QueryId) -> Result<(), ServiceError> {
        let store = mutex_lock(&self.queries, "queries")?;
        let entry = store
            .entries
            .get(query_id)
            .ok_or_else(|| ServiceError::NotFound(format!("query not found: {query_id}")))?;
        entry.cancel.store(true, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn validate_filter(
        &self,
        expr: &str,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<FilterValidation, ServiceError> {
        let schema = self.schema(source_id, dataset_id)?;
        let (_parsed, validation) = forensic_db_filter::validate_filter(expr, &schema);
        Ok(validation)
    }

    fn filter_fields(
        &self,
        source_id: &SourceId,
        dataset_id: &DatasetId,
    ) -> Result<Vec<FieldSchema>, ServiceError> {
        Ok(self.schema(source_id, dataset_id)?.fields)
    }

    fn raw_size(&self, target: &RawTarget) -> Result<u64, ServiceError> {
        match target {
            RawTarget::SourceMain(source_id) => {
                let source = self.get_source(source_id)?;
                file_len(&source.open_path)
            }
            RawTarget::SourceWal(source_id) => {
                let source = self.get_source(source_id)?;
                optional_file_len(&source.wal_path)
            }
            RawTarget::Blob(blob_id) => {
                let source = self.find_blob_source(blob_id)?;
                let backend = read_lock(&source.backend, "backend")?;
                match &*backend {
                    Backend::Sqlite(sqlite) => sqlite.blob_size(blob_id),
                    _ => Err(ServiceError::NotFound(format!(
                        "blob reference not found: {blob_id}"
                    ))),
                }
            }
        }
    }

    fn raw_read(
        &self,
        target: &RawTarget,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, ServiceError> {
        let capped = len.min(MAX_RAW_READ_BYTES);
        match target {
            RawTarget::SourceMain(source_id) => {
                let source = self.get_source(source_id)?;
                read_file_slice(&source.open_path, offset, capped)
            }
            RawTarget::SourceWal(source_id) => {
                let source = self.get_source(source_id)?;
                if !source.wal_path.exists() {
                    return Ok(Vec::new());
                }
                read_file_slice(&source.wal_path, offset, capped)
            }
            RawTarget::Blob(blob_id) => {
                let source = self.find_blob_source(blob_id)?;
                let backend = read_lock(&source.backend, "backend")?;
                match &*backend {
                    Backend::Sqlite(sqlite) => sqlite.read_blob(blob_id, offset, capped),
                    _ => Err(ServiceError::NotFound(format!(
                        "blob reference not found: {blob_id}"
                    ))),
                }
            }
        }
    }

    fn byte_search(
        &self,
        target: &RawTarget,
        mode: ByteSearchMode,
    ) -> Result<SearchId, ServiceError> {
        let source_id = self.target_source_id(target)?;
        let search_id = generate_search_id();
        let cancel = Arc::new(AtomicBool::new(false));
        let scanned_bytes = Arc::new(AtomicU64::new(0));
        let total_bytes = Arc::new(AtomicU64::new(0));
        let live_hit_count = Arc::new(AtomicUsize::new(0));
        let progress = Arc::new(Mutex::new(SearchProgress {
            state: "running".to_string(),
            hits: Vec::new(),
            truncated: false,
            truncated_reason: None,
            scanned_bytes: 0,
            total_bytes: 0,
            error: None,
        }));
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        {
            let mut store = mutex_lock(&self.searches, "searches")?;
            store.insert(
                search_id.clone(),
                SearchSession {
                    source_id: source_id.clone(),
                    cancel: cancel.clone(),
                    scanned_bytes: scanned_bytes.clone(),
                    total_bytes: total_bytes.clone(),
                    live_hit_count: live_hit_count.clone(),
                    done: done.clone(),
                    progress: progress.clone(),
                },
            );
        }
        let _done_guard = SearchDoneGuard(done);
        let options = SearchOptions::default();
        let counters = SearchProgressCounters {
            scanned_bytes: Some(scanned_bytes.as_ref()),
            hit_count: Some(live_hit_count.as_ref()),
        };
        let search_result: Result<SearchOutcome, ServiceError> = (|| match target {
            RawTarget::SourceMain(id) => {
                let source = self.get_source(id)?;
                let mut file = File::open(&source.open_path).map_err(|error| {
                    ServiceError::Io(format!(
                        "failed to open working copy {}: {error}",
                        source.open_path.display()
                    ))
                })?;
                let len = file
                    .metadata()
                    .map_err(|error| {
                        ServiceError::Io(format!(
                            "failed to stat working copy {}: {error}",
                            source.open_path.display()
                        ))
                    })?
                    .len();
                total_bytes.store(len, AtomicOrdering::Relaxed);
                search_reader_with_progress(
                    &mut file,
                    len,
                    &mode,
                    &options,
                    Some(cancel.as_ref()),
                    Some(&counters),
                )
            }
            RawTarget::SourceWal(id) => {
                let source = self.get_source(id)?;
                if source.wal_path.exists() {
                    let mut file = File::open(&source.wal_path).map_err(|error| {
                        ServiceError::Io(format!(
                            "failed to open working copy WAL {}: {error}",
                            source.wal_path.display()
                        ))
                    })?;
                    let len = file
                        .metadata()
                        .map_err(|error| {
                            ServiceError::Io(format!(
                                "failed to stat working copy WAL {}: {error}",
                                source.wal_path.display()
                            ))
                        })?
                        .len();
                    total_bytes.store(len, AtomicOrdering::Relaxed);
                    search_reader_with_progress(
                        &mut file,
                        len,
                        &mode,
                        &options,
                        Some(cancel.as_ref()),
                        Some(&counters),
                    )
                } else {
                    let mut empty = io::Cursor::new(Vec::<u8>::new());
                    search_reader_with_progress(
                        &mut empty,
                        0,
                        &mode,
                        &options,
                        Some(cancel.as_ref()),
                        Some(&counters),
                    )
                }
            }
            RawTarget::Blob(blob_id) => {
                let bytes = self.read_blob_bytes_bounded(blob_id, MAX_BLOB_SEARCH_BYTES)?;
                total_bytes.store(bytes.len() as u64, AtomicOrdering::Relaxed);
                search_bytes_with_progress(
                    &bytes,
                    &mode,
                    &options,
                    Some(cancel.as_ref()),
                    Some(&counters),
                )
            }
        })();
        let outcome = match search_result {
            Ok(outcome) => outcome,
            Err(error) => {
                let mut store = mutex_lock(&self.searches, "searches")?;
                store.remove(&search_id);
                return Err(error);
            }
        };
        let hit_count = outcome.hits.len();
        {
            let mut guard = mutex_lock(&progress, "search_progress")?;
            guard.truncated = outcome.truncated;
            guard.truncated_reason = outcome.truncated_reason;
            guard.scanned_bytes = outcome.scanned_bytes;
            guard.total_bytes = outcome.total_bytes;
            guard.hits = outcome.hits;
            guard.state = "completed".to_string();
        }
        let mut meta = BTreeMap::new();
        meta.insert("search_id".to_string(), search_id.to_string());
        meta.insert("target".to_string(), target_label(target).to_string());
        meta.insert(
            "mode".to_string(),
            byte_search_mode_label(&mode).to_string(),
        );
        meta.insert("hits".to_string(), hit_count.to_string());
        self.evidence
            .logger()
            .log(Some(source_id), "byte_search", meta)?;
        Ok(search_id)
    }

    fn search_hits(
        &self,
        search_id: &SearchId,
        page: u32,
        page_size: u32,
    ) -> Result<PageResult<ByteSearchHit>, ServiceError> {
        if page_size == 0 {
            return Err(ServiceError::InvalidArgument(
                "page_size must be greater than zero".to_string(),
            ));
        }
        let progress = {
            let mut store = mutex_lock(&self.searches, "searches")?;
            let progress = store
                .entries
                .get(search_id)
                .ok_or_else(|| ServiceError::NotFound(format!("search not found: {search_id}")))?
                .progress
                .clone();
            if let Some(position) = store.order.iter().position(|id| id == search_id) {
                if let Some(found) = store.order.remove(position) {
                    store.order.push_back(found);
                }
            }
            progress
        };
        let guard = mutex_lock(&progress, "search_progress")?;
        let total = guard.hits.len();
        let start_u64 = u64::from(page) * u64::from(page_size);
        let start = usize::try_from(start_u64).unwrap_or(usize::MAX).min(total);
        let end = start.saturating_add(page_size as usize).min(total);
        let rows = guard.hits[start..end].to_vec();
        let has_more = end < total;
        let next_cursor = has_more.then(|| (page + 1).to_string());
        Ok(PageResult {
            rows,
            next_cursor,
            has_more,
            total_estimate: Some(total as u64),
            type_mismatch_count: 0,
        })
    }

    fn cancel_search(&self, search_id: &SearchId) -> Result<(), ServiceError> {
        let store = mutex_lock(&self.searches, "searches")?;
        let session = store
            .entries
            .get(search_id)
            .ok_or_else(|| ServiceError::NotFound(format!("search not found: {search_id}")))?;
        session.cancel.store(true, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn export(
        &self,
        query_id: &QueryId,
        format: ExportFormat,
        options: ExportOptions,
    ) -> Result<ExportResult, ServiceError> {
        let query = self.get_query(query_id)?;
        let output_path = options
            .output_path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .ok_or_else(|| {
                ServiceError::InvalidArgument("export output path must not be empty".to_string())
            })?
            .to_string();
        let source = self.get_source(&query.source_id)?;
        // F-02: Enforce SHA-256 gate BEFORE scanning rows, and forbid overwriting original/companion/working-copy paths.
        let sha256 = Some(self.evidence.ensure_hash_ready(&query.source_id)?);
        validate_export_target(Path::new(&output_path), &source)?;
        if matches!(format, ExportFormat::Csv) {
            let mut meta_os = std::ffi::OsString::from(&output_path);
            meta_os.push(".meta.json");
            validate_export_target(Path::new(&meta_os), &source)?;
        }

        let schema = self.schema(&query.source_id, &query.dataset_id)?;
        let view_mode = read_lock(&source.view_mode, "view_mode")?.clone();
        let tz_offset_secs = query
            .filter
            .as_ref()
            .map(|filter| filter.tz_offset_secs)
            .unwrap_or(DEFAULT_TZ_OFFSET_SECS);
        let has_explicit_limit = options.limit.is_some();
        let max_rows = match options.limit {
            Some(l) => {
                let requested = usize::try_from(l).unwrap_or(usize::MAX);
                if requested > MAX_EXPORT_ROWS {
                    return Err(ServiceError::InvalidArgument(format!(
                        "export limit ({requested}) exceeds the maximum of {MAX_EXPORT_ROWS} rows"
                    )));
                }
                requested
            }
            None => MAX_EXPORT_ROWS,
        };
        let provenance = ExportProvenance {
            original_path: source.original_path.display().to_string(),
            sha256,
            view_mode,
            dataset: query.dataset_id.to_string(),
            filter: query.filter.as_ref().map(|filter| filter.raw.clone()),
            sort: query.sort.clone(),
            tz_offset_secs,
            exported_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            row_count: 0,
        };
        let mut cursor: Option<String> = None;
        let mut done = max_rows == 0;
        let mut fetched_total = 0usize;
        let page_iter = std::iter::from_fn(|| {
            if done {
                return None;
            }
            let remaining = max_rows.saturating_sub(fetched_total);
            if remaining == 0 {
                done = true;
                return None;
            }
            let page_limit = STREAMING_SCAN_PAGE_SIZE.min(remaining) as u32;
            match self.fetch(query_id, cursor.clone(), page_limit) {
                Ok(mut page) => {
                    if page.rows.len() > remaining {
                        page.rows.truncate(remaining);
                    }
                    fetched_total = fetched_total.saturating_add(page.rows.len());
                    if fetched_total >= max_rows {
                        done = true;
                        if !has_explicit_limit && page.has_more {
                            return Some(Err(ServiceError::InvalidArgument(format!(
                                "export exceeds the maximum of {MAX_EXPORT_ROWS} rows"
                            ))));
                        }
                    } else if !page.has_more {
                        done = true;
                    } else {
                        match page.next_cursor {
                            Some(next) => cursor = Some(next),
                            None => done = true,
                        }
                    }
                    Some(Ok(page.rows))
                }
                Err(err) => {
                    done = true;
                    Some(Err(err))
                }
            }
        });
        let result = export_rows_streaming(
            Path::new(&output_path),
            format,
            &schema,
            page_iter,
            &options,
            &provenance,
            |blob_id| self.read_blob_bytes_bounded(blob_id, MAX_EXPORT_BLOB_BYTES),
        )?;
        let mut meta = BTreeMap::new();
        meta.insert("format".to_string(), export_format_label(&result.format).to_string());
        meta.insert("path".to_string(), result.path.clone());
        meta.insert("row_count".to_string(), result.row_count.to_string());
        meta.insert("bytes_written".to_string(), result.bytes_written.to_string());
        self.evidence
            .logger()
            .log(Some(query.source_id.clone()), "export", meta)?;
        Ok(result)
    }

    fn session_log(&self, source_id: Option<&SourceId>) -> Result<Vec<SessionEvent>, ServiceError> {
        self.evidence.logger().read_events(source_id)
    }

    fn list_pages(
        &self,
        source_id: &SourceId,
        start_page: u32,
        limit: u32,
    ) -> Result<Vec<PageSummary>, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "page-level listing is only supported for SQLite sources".to_string(),
            ));
        }
        let reader = SqlitePageReader::open(&source.open_path).map_err(ServiceError::Io)?;
        reader
            .list_pages(start_page, limit)
            .map_err(ServiceError::Io)
    }

    fn read_page(
        &self,
        source_id: &SourceId,
        page_number: u32,
    ) -> Result<PageData, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "page-level reading is only supported for SQLite sources".to_string(),
            ));
        }
        let reader = SqlitePageReader::open(&source.open_path).map_err(ServiceError::Io)?;
        reader.read_page(page_number).map_err(ServiceError::Io)
    }

    fn open_sqlcipher(
        &self,
        path: &str,
        mode: OpenMode,
        params: SqlCipherParams,
    ) -> Result<SourceInfo, ServiceError> {
        self.open_sqlcipher_with_deadline(path, mode, params, None)
    }

    fn execute_sql(
        &self,
        source_id: &SourceId,
        sql: &str,
        limit: u32,
    ) -> Result<SqlQueryResult, ServiceError> {
        let source = self.get_source(source_id)?;
        let backend = read_lock(&source.backend, "backend")?;
        match &*backend {
            Backend::Sqlite(sqlite) => sqlite.execute_readonly_sql_with_cancel_and_deadline(
                sql,
                limit,
                32,
                Some(source.closing_cancel.clone()),
                None,
            ),
            _ => Err(ServiceError::Unsupported(
                "read-only SQL console is only supported for SQLite sources".to_string(),
            )),
        }
    }

    fn locate_offset(
        &self,
        source_id: &SourceId,
        offset: u64,
    ) -> Result<LocateResult, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "offset-to-page lookup is only supported for SQLite sources".to_string(),
            ));
        }
        let reader = SqlitePageReader::open(&source.open_path).map_err(ServiceError::Io)?;
        let page_size = reader.page_size();
        let page_num = (offset / u64::from(page_size)) + 1;
        let page_no_u32 = u32::try_from(page_num)
            .map_err(|_| ServiceError::InvalidArgument("offset exceeds u32 page range".to_string()))?;
        let page_data = reader.read_page(page_no_u32).map_err(ServiceError::Io)?;
        let table_map = {
            let backend = read_lock(&source.backend, "backend")?;
            match &*backend {
                Backend::Sqlite(sqlite) => sqlite.rootpage_table_map().unwrap_or_default(),
                _ => HashMap::new(),
            }
        };
        let table = table_map.get(&page_no_u32).cloned().or_else(|| {
            if page_no_u32 == 1 {
                Some("sqlite_schema".to_string())
            } else {
                None
            }
        });
        let page_offset = offset % u64::from(page_size);
        let region = if page_no_u32 == 1 && page_offset < 100 {
            Some(RegionSpan {
                kind: "FileHeader".to_string(),
                offset: 0,
                len: 100,
                label: Some("SQLite 100-byte Database Header".to_string()),
            })
        } else {
            Some(RegionSpan {
                kind: page_data.summary.page_kind.clone(),
                offset: page_data.summary.offset,
                len: u64::from(page_data.summary.len),
                label: page_data.summary.label.clone(),
            })
        };
        let description = Some(format!(
            "第 {page_no_u32} 页（页内偏移 +0x{page_offset:x}），类型: {}{}",
            page_data.summary.page_kind,
            table
                .as_ref()
                .map(|t| format!("，关联对象: {t}"))
                .unwrap_or_default()
        ));
        Ok(LocateResult {
            offset,
            page: page_num,
            page_size,
            kind: page_data.summary.page_kind,
            table,
            rowid: None,
            region,
            description,
        })
    }

    fn decode_blob(
        &self,
        target: &RawTarget,
        max_depth: u32,
    ) -> Result<Vec<DecodeNode>, ServiceError> {
        const MAX_DECODE_INPUT_BYTES: u64 = 16 * 1024 * 1024;
        let total_size = self.raw_size(target)?;
        if total_size > MAX_DECODE_INPUT_BYTES {
            return Err(ServiceError::InvalidArgument(format!(
                "BLOB 体积 ({total_size} B) 超过自动解码上限 ({} MiB)，请使用 Hex 视图查看",
                MAX_DECODE_INPUT_BYTES / (1024 * 1024)
            )));
        }
        let bytes = match target {
            RawTarget::Blob(blob_id) => self.read_blob_bytes(blob_id)?,
            RawTarget::SourceMain(_) | RawTarget::SourceWal(_) => {
                let sz = total_size.min(4 * 1024 * 1024) as usize;
                self.raw_read(target, 0, sz)?
            }
        };
        Ok(decode_blob_chain(&bytes, max_depth.clamp(1, 8) as usize))
    }
}

impl Drop for CoreService {
    fn drop(&mut self) {
        let _ = self.retry_pending_ephemeral_cleanups();
    }
}

fn decode_hex_str(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_string());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let (pairs, _) = cleaned.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_path_for_compare(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    if a.exists() && b.exists() && same_file::is_same_file(a, b).unwrap_or(false) {
        return true;
    }
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    #[cfg(windows)]
    {
        na.to_string_lossy()
            .eq_ignore_ascii_case(&nb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        na == nb
    }
}

fn validate_export_target(output: &Path, source: &SourceEntry) -> Result<(), ServiceError> {
    let mut protected = vec![
        source.original_path.clone(),
        source.open_path.clone(),
        source.wal_path.clone(),
    ];
    for suffix in ["-wal", "-shm", "-journal", ".crc"] {
        protected.push(companion_path(&source.original_path, suffix));
        protected.push(companion_path(&source.open_path, suffix));
    }
    for guard in &protected {
        if paths_equal_platform(output, guard) {
            return Err(ServiceError::PermissionDenied(format!(
                "导出路径禁止覆盖原始检材、伴生文件或工作副本: {}",
                output.display()
            )));
        }
    }
    if let Some(copy_dir) = &source.working_copy_dir {
        let norm_out = normalize_path_for_compare(output);
        let norm_dir = normalize_path_for_compare(copy_dir);
        #[cfg(windows)]
        let inside = norm_out
            .to_string_lossy()
            .to_ascii_lowercase()
            .starts_with(&norm_dir.to_string_lossy().to_ascii_lowercase());
        #[cfg(not(windows))]
        let inside = norm_out.starts_with(&norm_dir);
        if inside {
            return Err(ServiceError::PermissionDenied(format!(
                "导出路径禁止写入受控工作副本目录: {}",
                output.display()
            )));
        }
    }
    Ok(())
}

fn companion_path(path: &Path, suffix: &str) -> PathBuf {
    let mut file_name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    file_name.push(suffix);
    path.with_file_name(file_name)
}

fn view_mode_label(mode: &ViewMode) -> &'static str {
    match mode {
        ViewMode::MainWithWal => "main-with-wal",
        ViewMode::MainOnly => "main-only",
        ViewMode::WalFrames => "wal-frames",
    }
}

fn target_label(target: &RawTarget) -> &'static str {
    match target {
        RawTarget::SourceMain(_) => "main",
        RawTarget::SourceWal(_) => "wal",
        RawTarget::Blob(_) => "blob",
    }
}

fn byte_search_mode_label(mode: &ByteSearchMode) -> &'static str {
    match mode {
        ByteSearchMode::Text { .. } => "text",
        ByteSearchMode::HexPattern { .. } => "hex",
        ByteSearchMode::ByteRegex { .. } => "regex",
    }
}

fn export_format_label(format: &ExportFormat) -> &'static str {
    match format {
        ExportFormat::Csv => "csv",
        ExportFormat::JsonLines => "jsonl",
    }
}

fn plist_fields() -> Vec<FieldSchema> {
    ["path", "type", "value"]
        .into_iter()
        .map(|name| FieldSchema {
            name: name.to_string(),
            declared_type: "TEXT".to_string(),
            storage_affinity: "TEXT".to_string(),
            semantic: None,
            pushdown: false,
        })
        .collect()
}

fn raw_fields() -> Vec<FieldSchema> {
    Vec::new()
}

fn exact_count(count: usize) -> CountResult {
    let count = count as u64;
    CountResult {
        exact: Some(count),
        estimate: count,
        is_exact: true,
    }
}

fn fetch_in_memory_rows(
    rows: &[RowData],
    fields: &[FieldSchema],
    cursor: Option<&str>,
    limit: usize,
    sort: &[forensic_db_service::SortSpec],
) -> Result<PageResult<RowData>, ServiceError> {
    if limit == 0 {
        return Err(ServiceError::InvalidArgument(
            "limit must be greater than zero".to_string(),
        ));
    }
    let offset = match cursor {
        None => 0usize,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ServiceError::InvalidArgument("invalid pagination cursor".to_string()))?,
    };
    let mut ordered = rows.to_vec();
    sort_rows(&mut ordered, fields, sort)?;
    let total = ordered.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let page_rows = ordered[start..end].to_vec();
    let has_more = end < total;
    let next_cursor = has_more.then(|| end.to_string());
    Ok(PageResult {
        rows: page_rows,
        next_cursor,
        has_more,
        total_estimate: Some(total as u64),
        type_mismatch_count: 0,
    })
}

/// Stream-evaluate a non-pushdown filter over SQLite pages without materializing
/// the full table in memory: skips `offset` matching rows and stops once `limit + 1`
/// matches are collected (bounded by `MAX_NON_PUSHDOWN_SCAN_ROWS`).
fn stream_filter_sqlite_page(
    sqlite: &SqliteSource,
    dataset: &DatasetId,
    filter: &QueryFilter,
    cursor: Option<&str>,
    limit: usize,
    sort: &[forensic_db_service::SortSpec],
    cancel: Option<Arc<AtomicBool>>,
) -> Result<PageResult<RowData>, ServiceError> {
    let start_match_offset = match cursor {
        Some(raw) => raw.parse::<usize>().map_err(|_| {
            ServiceError::InvalidArgument(format!("invalid streaming cursor: {raw}"))
        })?,
        None => 0,
    };
    let mut matched_seen = 0usize;
    let mut scanned_total = 0usize;
    let mut type_mismatch_count = 0u64;
    let mut collected: Vec<RowData> = Vec::with_capacity(limit.min(512) + 1);
    let mut page_cursor: Option<String> = None;

    loop {
        if cancel
            .as_ref()
            .is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
        {
            return Err(ServiceError::Cancelled("query cancelled".to_string()));
        }
        let page = sqlite.fetch_page(
            dataset,
            page_cursor.as_deref(),
            STREAMING_SCAN_PAGE_SIZE,
            sort,
            cancel.clone(),
            None,
        )?;
        for row in page.rows {
            scanned_total += 1;
            if scanned_total > MAX_NON_PUSHDOWN_SCAN_ROWS {
                return Err(ServiceError::InvalidArgument(format!(
                    "非下推过滤扫描超过上限 ({MAX_NON_PUSHDOWN_SCAN_ROWS} 行)，请使用可下推字段条件或只读 SQL 控制台"
                )));
            }
            let outcome = eval_row(&filter.expr, &row, &filter.schema, filter.tz_offset_secs);
            type_mismatch_count = type_mismatch_count.saturating_add(outcome.type_mismatches);
            if outcome.matched {
                if matched_seen >= start_match_offset {
                    collected.push(row);
                    if collected.len() > limit {
                        break;
                    }
                }
                matched_seen += 1;
            }
        }
        if collected.len() > limit || !page.has_more {
            break;
        }
        match page.next_cursor {
            Some(next) => page_cursor = Some(next),
            None => break,
        }
    }

    let has_more = collected.len() > limit;
    if has_more {
        collected.truncate(limit);
    }
    let next_cursor = if has_more {
        Some((start_match_offset + collected.len()).to_string())
    } else {
        None
    };
    Ok(PageResult {
        rows: collected,
        next_cursor,
        has_more,
        total_estimate: None,
        type_mismatch_count,
    })
}

/// Stream-count matching rows for a non-pushdown SQLite filter in O(1) row memory.
fn stream_count_sqlite_rows(
    sqlite: &SqliteSource,
    dataset: &DatasetId,
    filter: &QueryFilter,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<CountResult, ServiceError> {
    let mut matched = 0usize;
    let mut scanned_total = 0usize;
    let mut page_cursor: Option<String> = None;
    loop {
        if cancel
            .as_ref()
            .is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
        {
            return Err(ServiceError::Cancelled("query cancelled".to_string()));
        }
        let page = sqlite.fetch_page_on_count_connection(
            dataset,
            page_cursor.as_deref(),
            STREAMING_SCAN_PAGE_SIZE,
            &[],
            cancel.clone(),
            None,
        )?;
        for row in &page.rows {
            scanned_total += 1;
            if scanned_total > MAX_NON_PUSHDOWN_SCAN_ROWS {
                return Err(ServiceError::InvalidArgument(format!(
                    "非下推过滤计数超过上限 ({MAX_NON_PUSHDOWN_SCAN_ROWS} 行)"
                )));
            }
            if eval_row(&filter.expr, row, &filter.schema, filter.tz_offset_secs).matched {
                matched += 1;
            }
        }
        if !page.has_more {
            break;
        }
        match page.next_cursor {
            Some(next) => page_cursor = Some(next),
            None => break,
        }
    }
    Ok(exact_count(matched))
}

fn filter_rows(
    rows: &[RowData],
    schema: &DatasetSchema,
    expr: &Expr,
    tz_offset_secs: i32,
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
) -> Result<(Vec<RowData>, u64), ServiceError> {
    let mut matched = Vec::new();
    let mut type_mismatch_count = 0u64;
    for (idx, row) in rows.iter().enumerate() {
        if idx % 256 == 0
            && (query_cancel.is_some_and(|f| f.load(AtomicOrdering::Relaxed))
                || source_cancel.is_some_and(|f| f.load(AtomicOrdering::Relaxed)))
        {
            return Err(ServiceError::Cancelled("in-memory filter cancelled".to_string()));
        }
        let outcome = eval_row(expr, row, schema, tz_offset_secs);
        type_mismatch_count = type_mismatch_count.saturating_add(outcome.type_mismatches);
        if outcome.matched {
            matched.push(row.clone());
        }
    }
    Ok((matched, type_mismatch_count))
}

fn fetch_filtered_in_memory(
    rows: &[RowData],
    filter: &QueryFilter,
    cursor: Option<&str>,
    limit: usize,
    sort: &[forensic_db_service::SortSpec],
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
) -> Result<PageResult<RowData>, ServiceError> {
    if limit == 0 {
        return Err(ServiceError::InvalidArgument(
            "limit must be greater than zero".to_string(),
        ));
    }
    let offset = match cursor {
        None => 0usize,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ServiceError::InvalidArgument("invalid pagination cursor".to_string()))?,
    };
    let mut ordered = rows.to_vec();
    sort_rows(&mut ordered, &filter.schema.fields, sort)?;
    let (matched, type_mismatch_count) = filter_rows(
        &ordered,
        &filter.schema,
        &filter.expr,
        filter.tz_offset_secs,
        query_cancel,
        source_cancel,
    )?;
    let total = matched.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let page_rows = matched[start..end].to_vec();
    let has_more = end < total;
    let next_cursor = has_more.then(|| end.to_string());
    Ok(PageResult {
        rows: page_rows,
        next_cursor,
        has_more,
        total_estimate: Some(total as u64),
        type_mismatch_count,
    })
}

fn sort_rows(
    rows: &mut [RowData],
    fields: &[FieldSchema],
    sort: &[forensic_db_service::SortSpec],
) -> Result<(), ServiceError> {
    if sort.is_empty() {
        return Ok(());
    }
    let mut keys = Vec::with_capacity(sort.len());
    for spec in sort {
        let index = fields
            .iter()
            .position(|field| field.name == spec.field)
            .ok_or_else(|| {
                ServiceError::InvalidArgument(format!("unknown sort field: {}", spec.field))
            })?;
        let descending = matches!(spec.dir, forensic_db_service::SortDir::Desc);
        keys.push((index, descending));
    }
    rows.sort_by(|left, right| {
        for (index, descending) in &keys {
            let ordering = compare_cell_values(left.values.get(*index), right.values.get(*index));
            let ordering = if *descending {
                ordering.reverse()
            } else {
                ordering
            };
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        Ordering::Equal
    });
    Ok(())
}

fn cell_rank(value: Option<&CellValue>) -> u8 {
    match value {
        None | Some(CellValue::Null) => 0,
        Some(CellValue::Int(_)) | Some(CellValue::Float(_)) => 1,
        Some(CellValue::Text(_)) => 2,
        Some(CellValue::BlobRef { .. }) => 3,
    }
}

fn compare_cell_values(left: Option<&CellValue>, right: Option<&CellValue>) -> Ordering {
    let left_rank = cell_rank(left);
    let right_rank = cell_rank(right);
    if left_rank != right_rank {
        return left_rank.cmp(&right_rank);
    }
    match (left, right) {
        (Some(CellValue::Int(a)), Some(CellValue::Int(b))) => a.cmp(b),
        (Some(CellValue::Float(a)), Some(CellValue::Float(b))) => {
            a.partial_cmp(b).unwrap_or(Ordering::Equal)
        }
        (Some(CellValue::Int(a)), Some(CellValue::Float(b))) => {
            (*a as f64).partial_cmp(b).unwrap_or(Ordering::Equal)
        }
        (Some(CellValue::Float(a)), Some(CellValue::Int(b))) => {
            a.partial_cmp(&(*b as f64)).unwrap_or(Ordering::Equal)
        }
        (Some(CellValue::Text(a)), Some(CellValue::Text(b))) => a.cmp(b),
        (
            Some(CellValue::BlobRef {
                preview_hex: left_hex,
                len: left_len,
                ..
            }),
            Some(CellValue::BlobRef {
                preview_hex: right_hex,
                len: right_len,
                ..
            }),
        ) => left_len
            .cmp(right_len)
            .then_with(|| left_hex.cmp(right_hex)),
        _ => Ordering::Equal,
    }
}

fn file_len(path: &Path) -> Result<u64, ServiceError> {
    std::fs::metadata(path)
        .map(|metadata| metadata.len())
        .map_err(|error| ServiceError::Io(format!("failed to stat {}: {error}", path.display())))
}

fn optional_file_len(path: &Path) -> Result<u64, ServiceError> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(ServiceError::Io(format!(
            "failed to stat {}: {error}",
            path.display()
        ))),
    }
}

fn read_file_slice(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>, ServiceError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut file = File::open(path)
        .map_err(|error| ServiceError::Io(format!("failed to open {}: {error}", path.display())))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| ServiceError::Io(format!("failed to seek {}: {error}", path.display())))?;
    let mut buffer = vec![0u8; len];
    let mut total = 0usize;
    while total < len {
        let read = file.read(&mut buffer[total..]).map_err(|error| {
            ServiceError::Io(format!("failed to read {}: {error}", path.display()))
        })?;
        if read == 0 {
            break;
        }
        total += read;
    }
    buffer.truncate(total);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn core_service_is_send_and_sync() {
        assert_send_sync::<CoreService>();
    }

    #[test]
    fn plugin_bidirectional_host_sqlite_reads_uncheckpointed_wal() {
        let plugins_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("plugins");
        if !plugins_dir.join("wechat-ios").join("manifest.json").is_file() {
            return;
        }

        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let contact_db = work.path().join("WCDB_Contact.sqlite");
        let msg_db = work.path().join("message_1.sqlite");

        // MD5("wxid_alice") = 148c19e09cf3f2a57ef729d8d157d167
        // Use a deterministic table name matching wxid_alice MD5.
        let alice_md5 = "148c19e09cf3f2a57ef729d8d157d167";
        {
            let conn = rusqlite::Connection::open(&contact_db).expect("open contact db");
            conn.execute(
                "CREATE TABLE Friend (userName TEXT, dbContactRemark BLOB)",
                [],
            )
            .expect("create Friend");
            // Protobuf wire: field 1 (string) = "AliceRemark"
            let mut pb = vec![0x0a, 11];
            pb.extend_from_slice(b"AliceRemark");
            conn.execute(
                "INSERT INTO Friend (userName, dbContactRemark) VALUES (?1, ?2)",
                rusqlite::params!["wxid_alice", pb],
            )
            .expect("insert contact");
        }

        // Keep WAL writer open with autocheckpoint=0 so the second message lives ONLY in -wal.
        let msg_conn = rusqlite::Connection::open(&msg_db).expect("open msg db");
        msg_conn
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;",
            )
            .expect("enable wal");
        let create_sql = format!(
            "CREATE TABLE \"Chat_{alice_md5}\" (CreateTime INTEGER, Des INTEGER, Message TEXT, Type INTEGER)"
        );
        msg_conn.execute(&create_sql, []).expect("create chat table");
        let insert_sql = format!(
            "INSERT INTO \"Chat_{alice_md5}\" (CreateTime, Des, Message, Type) VALUES (?1, ?2, ?3, ?4)"
        );
        msg_conn
            .execute(&insert_sql, rusqlite::params![1700000100_i64, 0, "base_msg", 1])
            .expect("insert base msg");
        msg_conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint base");
        msg_conn
            .execute(&insert_sql, rusqlite::params![1700000200_i64, 1, "wal_only_secret_msg", 1])
            .expect("insert wal-only msg");

        assert!(
            work.path().join("message_1.sqlite-wal").exists(),
            "expected -wal sidecar file to exist"
        );

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let res = service
            .call_plugin(
                &plugins_dir,
                "wechat-ios-timeline",
                "timeline.extract",
                serde_json::json!({
                    "path": work.path().to_string_lossy(),
                    "limit": 50
                }),
            )
            .expect("call wechat-ios plugin");

        assert_eq!(
            res.get("used_host_sqlite").and_then(|v| v.as_bool()),
            Some(true),
            "plugin should use host.sqlite.query: {res}"
        );
        let events = res
            .get("events")
            .and_then(|v| v.as_array())
            .expect("events array");
        assert!(
            events.iter().any(|e| {
                e.get("summary")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| s.contains("wal_only_secret_msg"))
            }),
            "WAL-only message must be recovered via host.sqlite.query: {res}"
        );
        assert!(
            service.list_sources().expect("list_sources").is_empty(),
            "temporary host sources opened during plugin call must be closed"
        );
        drop(msg_conn);
    }

    #[test]
    fn locate_row_walks_multipage_sqlite_btree() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("btree.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open db");
            conn.execute(
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)",
                [],
            )
            .expect("create notes");
            // Insert enough rows with ~200B payload to force multi-page interior+leaf B-Tree.
            let mut stmt = conn
                .prepare("INSERT INTO notes (id, body) VALUES (?1, ?2)")
                .expect("prepare");
            for i in 1..=120_i64 {
                let body = format!("ROW_MARKER_{i:04}_{}", "x".repeat(180));
                stmt.execute(rusqlite::params![i, body]).expect("insert");
            }
        }

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source");

        let located = service
            .locate_row(&info.id, "table:notes", 85)
            .expect("locate row 85");
        assert_eq!(located.rowid, Some(85));
        assert_eq!(located.table.as_deref(), Some("notes"));
        assert!(located.page >= 2, "expected leaf page >= 2, got {}", located.page);

        // Verify the located offset actually points to the cell containing ROW_MARKER_0085.
        let slice = service
            .raw_read(
                &forensic_db_service::RawTarget::SourceMain(info.id.clone()),
                located.offset,
                256,
            )
            .expect("raw_read");
        let text = String::from_utf8_lossy(&slice);
        assert!(
            text.contains("ROW_MARKER_0085"),
            "expected located cell bytes to contain ROW_MARKER_0085, got: {text:?}"
        );
        let _ = service.close(&info.id);
    }

    #[test]
    fn f01_close_removes_working_copy_and_corrupt_bplist_leaks_nothing() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("cleanup.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open db");
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)", [])
                .expect("create");
        }

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let copy_dir = PathBuf::from(info.working_copy_dir.expect("copy dir"));
        assert!(copy_dir.exists(), "working copy should exist while open");
        service.close(&info.id).expect("close");
        assert!(!copy_dir.exists(), "working copy must be deleted on close");
        assert!(db_path.exists(), "original evidence must remain untouched");

        // Corrupt bplist00 open failure must clean up active evidence and working copy.
        let bad_plist = work.path().join("corrupt.plist");
        std::fs::write(&bad_plist, b"bplist00INVALID_CORRUPT_BODY_1234567890")
            .expect("write corrupt plist");
        let err = service.open(
            &bad_plist.to_string_lossy(),
            forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
        );
        assert!(err.is_err(), "corrupt bplist must fail to open");
        assert!(
            service.list_sources().expect("list").is_empty(),
            "no active sources should remain after failed open"
        );
    }

    #[test]
    fn f02_export_refuses_to_overwrite_original_or_wal() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("guard.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open db");
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)", [])
                .expect("create");
            conn.execute("INSERT INTO items (name) VALUES ('safe')", [])
                .expect("insert");
        }
        let orig_bytes = std::fs::read(&db_path).expect("read original");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let _ = service.wait_hash(&info.id).expect("wait hash");
        let qid = service
            .query(forensic_db_service::QueryRequest {
                source_id: info.id.clone(),
                dataset_id: forensic_db_service::DatasetId::new("items"),
                filter: None,
                sort: Vec::new(),
                page_size: None,
                tz_offset_secs: None,
            })
            .expect("query");

        let opts_orig = forensic_db_service::ExportOptions {
            output_path: Some(db_path.to_string_lossy().into_owned()),
            include_metadata_header: false,
            include_decoded_timestamps: false,
            timezone: "UTC+08:00".to_string(),
            blob_mode: forensic_db_service::BlobExportMode::Skip,
            limit: None,
        };
        let err1 = service.export(&qid, forensic_db_service::ExportFormat::Csv, opts_orig);
        assert!(err1.is_err(), "exporting onto original DB must be rejected");

        let wal_target = work.path().join("guard.sqlite-wal");
        let opts_wal = forensic_db_service::ExportOptions {
            output_path: Some(wal_target.to_string_lossy().into_owned()),
            include_metadata_header: false,
            include_decoded_timestamps: false,
            timezone: "UTC+08:00".to_string(),
            blob_mode: forensic_db_service::BlobExportMode::Skip,
            limit: None,
        };
        let err2 = service.export(&qid, forensic_db_service::ExportFormat::JsonLines, opts_wal);
        assert!(err2.is_err(), "exporting onto -wal companion must be rejected");

        // R-07: Hardlink pointing to original DB must also be rejected.
        let hardlink_path = work.path().join("guard_hardlink.sqlite");
        if std::fs::hard_link(&db_path, &hardlink_path).is_ok() {
            let opts_hl = forensic_db_service::ExportOptions {
                output_path: Some(hardlink_path.to_string_lossy().into_owned()),
                include_metadata_header: false,
                include_decoded_timestamps: false,
                timezone: "UTC+08:00".to_string(),
                blob_mode: forensic_db_service::BlobExportMode::Skip,
                limit: None,
            };
            let err3 = service.export(&qid, forensic_db_service::ExportFormat::Csv, opts_hl);
            assert!(err3.is_err(), "exporting onto hardlink of original DB must be rejected");
        }

        assert_eq!(
            std::fs::read(&db_path).expect("re-read original"),
            orig_bytes,
            "original evidence bytes must be completely unchanged"
        );
        let _ = service.close(&info.id);
    }

    #[test]
    fn r01_async_byte_search_returns_id_immediately_and_reports_status() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let bin_path = work.path().join("blob.bin");
        let mut payload = vec![0xAAu8; 64 * 1024];
        payload[1024..1034].copy_from_slice(b"FINDME_123");
        std::fs::write(&bin_path, &payload).expect("write bin");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &bin_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");

        let sid = service
            .start_byte_search(
                &forensic_db_service::RawTarget::SourceMain(info.id.clone()),
                forensic_db_service::ByteSearchMode::Text {
                    pattern: "FINDME_123".to_string(),
                    encodings: vec!["utf-8".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .expect("start_byte_search");

        let mut final_status = None;
        for _ in 0..100 {
            let st = service.search_status(&sid).expect("search_status");
            if st.state != "running" {
                final_status = Some(st);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let st = final_status.expect("search should complete");
        assert_eq!(st.state, "completed");
        assert_eq!(st.hit_count, 1);
        assert_eq!(st.scanned_bytes, payload.len() as u64);
        assert_eq!(st.total_bytes, payload.len() as u64);
        assert!(!st.truncated);
        assert_eq!(st.truncated_reason, None);
        let page = service.search_hits(&sid, 0, 10).expect("search_hits");
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].offset, 1024);
        let _ = service.close(&info.id);
    }

    #[test]
    fn v2_02_search_store_eviction_cancels_evicted_running_session() {
        let mut store = SearchStore::new(1);
        let cancel_a = Arc::new(AtomicBool::new(false));
        let done_a = Arc::new((Mutex::new(false), Condvar::new()));
        let session_a = SearchSession {
            source_id: SourceId::new("src-1"),
            cancel: cancel_a.clone(),
            scanned_bytes: Arc::new(AtomicU64::new(0)),
            total_bytes: Arc::new(AtomicU64::new(100)),
            live_hit_count: Arc::new(AtomicUsize::new(0)),
            done: done_a.clone(),
            progress: Arc::new(Mutex::new(SearchProgress {
                state: "running".to_string(),
                hits: Vec::new(),
                truncated: false,
                truncated_reason: None,
                scanned_bytes: 0,
                total_bytes: 100,
                error: None,
            })),
        };
        store.insert(SearchId::new("s-1"), session_a);

        let cancel_b = Arc::new(AtomicBool::new(false));
        let done_b = Arc::new((Mutex::new(false), Condvar::new()));
        let session_b = SearchSession {
            source_id: SourceId::new("src-1"),
            cancel: cancel_b.clone(),
            scanned_bytes: Arc::new(AtomicU64::new(0)),
            total_bytes: Arc::new(AtomicU64::new(100)),
            live_hit_count: Arc::new(AtomicUsize::new(0)),
            done: done_b,
            progress: Arc::new(Mutex::new(SearchProgress {
                state: "running".to_string(),
                hits: Vec::new(),
                truncated: false,
                truncated_reason: None,
                scanned_bytes: 0,
                total_bytes: 100,
                error: None,
            })),
        };
        store.insert(SearchId::new("s-2"), session_b);

        assert!(
            cancel_a.load(AtomicOrdering::Relaxed),
            "evicting a running search session must set its cancel flag"
        );
        assert_eq!(
            store.draining.len(),
            1,
            "evicted running worker must remain tracked in draining until finished"
        );
        assert!(!cancel_b.load(AtomicOrdering::Relaxed));
        // Mark evicted worker finished and verify remove_source collects handles cleanly.
        *done_a.0.lock().unwrap() = true;
        let handles = store.remove_source(&SourceId::new("src-1"));
        assert_eq!(handles.len(), 1);
        assert!(cancel_b.load(AtomicOrdering::Relaxed));
    }

    #[test]
    fn v3_03_close_cancels_inflight_search_and_query_and_removes_working_copy() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("v303.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open db");
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO t VALUES (1, 'hello_v303');",
            )
            .expect("seed");
        }
        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let copy_path = service.get_source(&info.id).expect("src").open_path.clone();
        assert!(copy_path.is_file());

        // Start a query and an async byte search, then immediately close the source.
        let qid = service
            .query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new("t"),
                filter: None,
                sort: Vec::new(),
                page_size: Some(10),
                tz_offset_secs: None,
            })
            .expect("query");
        let query_cancel_flag = service.get_query(&qid).expect("qentry").cancel.clone();
        let sid = service
            .start_byte_search(
                &forensic_db_service::RawTarget::SourceMain(info.id.clone()),
                forensic_db_service::ByteSearchMode::Text {
                    pattern: "NOT_PRESENT_XYZ".to_string(),
                    encodings: vec!["utf-8".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .expect("start_byte_search");

        let report = service.close_with_report(&info.id).expect("close_with_report");
        assert!(report.ok);
        assert!(
            query_cancel_flag.load(AtomicOrdering::Relaxed),
            "closing source must set cancel=true on detached QueryEntry"
        );
        assert!(
            !copy_path.exists(),
            "working copy must be fully deleted after draining in-flight search/query handles"
        );
        assert!(matches!(
            service.fetch(&qid, None, 10),
            Err(ServiceError::NotFound(_))
        ));
        assert!(matches!(
            service.search_status(&sid),
            Err(ServiceError::NotFound(_))
        ));
    }

    #[test]
    fn v2_03_query_cancel_and_non_pushdown_count_use_dedicated_connection() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("v203.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open db");
            conn.execute_batch(
                "CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT);
                 INSERT INTO logs (id, msg) VALUES (1, 'alpha'), (2, 'beta'), (3, 'alpha_2');",
            )
            .expect("seed");
        }
        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");

        // Verify SQLite source opened with a dedicated count connection.
        {
            let src = service.get_source(&info.id).expect("source");
            let backend = read_lock(&src.backend, "backend").expect("backend");
            match &*backend {
                Backend::Sqlite(sqlite) => assert!(sqlite.has_dedicated_count_connection()),
                _ => panic!("expected sqlite backend"),
            }
        }

        // Non-pushdown filter (regex `=~`) must still count accurately via count_connection.
        let qid = service
            .query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new("logs"),
                filter: Some("msg matches \"^alpha\"".to_string()),
                sort: Vec::new(),
                page_size: Some(10),
                tz_offset_secs: None,
            })
            .expect("query");
        let cnt = service.count(&qid).expect("count");
        assert_eq!(cnt.exact, Some(2));

        // Cancelling the query id must interrupt subsequent fetch/count.
        service.cancel_query(&qid).expect("cancel");
        assert!(matches!(
            service.fetch(&qid, None, 10),
            Err(ServiceError::Cancelled(_))
        ));
        assert!(matches!(
            service.count(&qid),
            Err(ServiceError::Cancelled(_))
        ));
        let _ = service.close(&info.id);
    }

    #[test]
    fn v2_06_export_rejects_limit_above_max_and_writes_exact_jsonl_meta() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("v206.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open db");
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c');",
            )
            .expect("seed");
        }
        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        service.wait_hash(&info.id).expect("wait hash");

        let qid = service
            .query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new("t"),
                filter: None,
                sort: Vec::new(),
                page_size: Some(10),
                tz_offset_secs: None,
            })
            .expect("query");

        // Limit above MAX_EXPORT_ROWS must be rejected upfront.
        let out_over = work.path().join("over.jsonl");
        let err = service.export(
            &qid,
            forensic_db_service::ExportFormat::JsonLines,
            forensic_db_service::ExportOptions {
                output_path: Some(out_over.to_string_lossy().into_owned()),
                include_metadata_header: true,
                include_decoded_timestamps: false,
                timezone: "UTC+08:00".to_string(),
                blob_mode: forensic_db_service::BlobExportMode::Skip,
                limit: Some((MAX_EXPORT_ROWS + 1) as u64),
            },
        );
        assert!(matches!(err, Err(ServiceError::InvalidArgument(_))));

        // Valid limit=2 writes exact _meta.row_count=2 without pre-scan COUNT.
        let out_ok = work.path().join("ok.jsonl");
        let res = service
            .export(
                &qid,
                forensic_db_service::ExportFormat::JsonLines,
                forensic_db_service::ExportOptions {
                    output_path: Some(out_ok.to_string_lossy().into_owned()),
                    include_metadata_header: true,
                    include_decoded_timestamps: false,
                    timezone: "UTC+08:00".to_string(),
                    blob_mode: forensic_db_service::BlobExportMode::Skip,
                    limit: Some(2),
                },
            )
            .expect("export ok");
        assert_eq!(res.row_count, 2);
        let text = std::fs::read_to_string(&out_ok).expect("read jsonl");
        let first_line: serde_json::Value =
            serde_json::from_str(text.lines().next().unwrap()).expect("parse meta");
        assert_eq!(first_line["_meta"]["row_count"], 2);
        let _ = service.close(&info.id);
    }

    #[test]
    fn v3_05_plugin_host_sqlite_query_slow_sql_is_interrupted_by_deadline() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("plugin_slow.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create db");
            conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
                .expect("seed");
        }

        // Create a real plugin manifest + Python script that invokes `host.sqlite.query`
        // with a slow recursive CTE.
        let plugins_dir = work.path().join("plugins");
        let plug_dir = plugins_dir.join("slow-sql-plugin");
        std::fs::create_dir_all(&plug_dir).unwrap();
        let script_path = plug_dir.join("plugin.py");
        let py = r#"
import json, sys
hdr = b""
while not hdr.endswith(b"\r\n\r\n"):
    ch = sys.stdin.buffer.read(1)
    if not ch: sys.exit(0)
    hdr += ch
n = int([l for l in hdr.decode().split("\r\n") if l.lower().startswith("content-length:")][0].split(":")[1].strip())
req = json.loads(sys.stdin.buffer.read(n).decode())
db = req["params"]["db"]
cb = json.dumps({
    "jsonrpc": "2.0",
    "id": 99,
    "method": "host.sqlite.query",
    "params": {
        "path": db,
        "sql": "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 50000000) SELECT sum(x) FROM cnt"
    }
}).encode()
sys.stdout.buffer.write(f"Content-Length: {len(cb)}\r\n\r\n".encode() + cb)
sys.stdout.buffer.flush()
import time; time.sleep(10)
"#;
        std::fs::write(&script_path, py).unwrap();
        let manifest = serde_json::json!({
            "id": "slow-sql-plugin",
            "name": "Slow SQL Plugin",
            "version": "0.1.0",
            "kind": "app",
            "license": "MIT",
            "command": "python",
            "args": ["plugin.py"],
            "formats": ["sqlite"],
            "description_zh": "test"
        });
        std::fs::write(
            plug_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let started = Instant::now();
        // Allow plenty of time for Python interpreter startup so the test deterministically
        // enters `host.sqlite.query` and gets interrupted inside the slow recursive SQL CTE.
        let err = service
            .call_plugin_with_timeout(
                &plugins_dir,
                "slow-sql-plugin",
                "run",
                serde_json::json!({ "db": db_path.to_string_lossy() }),
                Duration::from_millis(900),
            )
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("timed out during host callback 'host.sqlite.query'"),
            "expected timeout specifically during host.sqlite.query, got: {msg}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "plugin slow host.sqlite.query + fast cleanup took too long: {:?}",
            started.elapsed()
        );
        // Ephemeral working copy must be cleanly removed after fast close.
        let sources_dir = sidecar.path().join("sources");
        if sources_dir.exists() {
            assert_eq!(std::fs::read_dir(&sources_dir).unwrap().count(), 0);
        }
    }

    #[test]
    fn r2_02_plugin_host_sqlite_rejects_non_sqlite_and_oversized_kdf_iter() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let json_path = work.path().join("huge.json");
        std::fs::write(&json_path, r#"{"hello": "not a sqlite database"}"#).unwrap();

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let mut opened = HashMap::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        // 1. Non-SQLite file must be rejected at lightweight 16-byte header probe.
        let err_json = service
            .handle_plugin_host_call(
                "host.sqlite.query",
                serde_json::json!({
                    "path": json_path.to_string_lossy(),
                    "sql": "SELECT 1"
                }),
                &mut opened,
                deadline,
            )
            .unwrap_err();
        assert!(
            err_json.contains("valid SQLite header"),
            "expected lightweight SQLite header rejection, got: {err_json}"
        );
        assert!(opened.is_empty());

        // 2. Oversized SQLCipher kdf_iter from plugin must be rejected immediately.
        let err_kdf = service
            .handle_plugin_host_call(
                "host.sqlite.query",
                serde_json::json!({
                    "path": json_path.to_string_lossy(),
                    "sql": "SELECT 1",
                    "sqlcipher": { "key": "secret", "kdf_iter": 10_000_000 }
                }),
                &mut opened,
                deadline,
            )
            .unwrap_err();
        assert!(
            err_kdf.contains("kdf_iter"),
            "expected kdf_iter cap rejection, got: {err_kdf}"
        );
    }

    #[test]
    fn r2_03_close_interrupts_concurrent_slow_execute_sql_and_removes_working_copy() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("concurrent_sql.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create db");
            conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
                .expect("seed");
        }

        let service = Arc::new(
            CoreService::new(Some(sidecar.path().to_path_buf())).expect("service"),
        );
        let info = service
            .open(
                &db_path.to_string_lossy(),
                forensic_db_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let copy_path = service.get_source(&info.id).expect("src").open_path.clone();
        assert!(copy_path.is_file());

        let (tx_started, rx_started) = std::sync::mpsc::channel();
        let bg_service = Arc::clone(&service);
        let bg_sid = info.id.clone();
        let handle = std::thread::spawn(move || {
            let _ = tx_started.send(());
            bg_service.execute_sql(
                &bg_sid,
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 50000000) SELECT sum(x) FROM cnt",
                10,
            )
        });

        rx_started.recv().expect("bg sql thread started");
        // Wait briefly until execute_sql has acquired the Arc<SourceEntry> (strong_count > 1).
        let src_ref = service.get_source(&info.id).expect("src");
        let wait_start = Instant::now();
        while Arc::strong_count(&src_ref) <= 2 && wait_start.elapsed() < Duration::from_millis(500)
        {
            std::thread::sleep(Duration::from_millis(2));
        }
        drop(src_ref);

        // Now close the source concurrently: closing_cancel must interrupt execute_sql
        // and remove the working copy cleanly without leaking handles.
        let report = service
            .close_with_report(&info.id)
            .expect("close_with_report must succeed once slow execute_sql is cancelled");
        assert!(report.ok);
        assert!(
            !copy_path.exists(),
            "working copy must be deleted after interrupting concurrent execute_sql"
        );

        let sql_res = handle.join().expect("join bg thread");
        assert!(
            matches!(sql_res, Err(ServiceError::Cancelled(_)) | Err(ServiceError::NotFound(_))),
            "expected concurrent execute_sql to be cancelled on close, got: {sql_res:?}"
        );
    }

    #[test]
    fn r3_01_close_busy_restores_closing_cancel_and_queries_and_allows_retry() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("r3_01_busy.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create db");
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO t VALUES (1, 'one'), (2, 'two');",
            )
            .expect("seed");
        }
        let json_path = work.path().join("r3_01_busy.json");
        std::fs::write(
            &json_path,
            r#"[{"name":"alpha","kind":"keep"},{"name":"beta","kind":"skip"}]"#,
        )
        .expect("write json");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let sqlite_info = service
            .open(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open sqlite");
        let json_info = service
            .open(
                &json_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open json");
        let sqlite_copy_dir =
            PathBuf::from(sqlite_info.working_copy_dir.clone().expect("copy dir"));
        assert!(sqlite_copy_dir.exists());

        let sql_query_id = service
            .query(QueryRequest {
                source_id: sqlite_info.id.clone(),
                dataset_id: DatasetId::new("t"),
                filter: None,
                sort: Vec::new(),
                page_size: Some(10),
                tz_offset_secs: None,
            })
            .expect("sql query");
        let json_query_id = service
            .query(QueryRequest {
                source_id: json_info.id.clone(),
                dataset_id: DatasetId::new("json:root"),
                filter: Some("value == \"alpha\"".to_string()),
                sort: Vec::new(),
                page_size: Some(10),
                tz_offset_secs: None,
            })
            .expect("json filtered query");
        assert_eq!(
            service
                .fetch(&json_query_id, None, 10)
                .expect("initial filtered in-memory fetch")
                .rows
                .len(),
            1
        );

        // Hold extra Arc<SourceEntry> handles so both closes time out as busy.
        let sqlite_held = service.get_source(&sqlite_info.id).expect("held sqlite");
        let json_held = service.get_source(&json_info.id).expect("held json");

        let err = service
            .close_with_report_with_timeout(&sqlite_info.id, Duration::from_millis(100))
            .expect_err("busy sqlite close must fail");
        assert!(
            matches!(err, ServiceError::Busy(_)),
            "expected Busy for sqlite source, got: {err:?}"
        );
        let err = service
            .close_with_report_with_timeout(&json_info.id, Duration::from_millis(100))
            .expect_err("busy json close must fail");
        assert!(
            matches!(err, ServiceError::Busy(_)),
            "expected Busy for json source, got: {err:?}"
        );

        let listed: Vec<SourceId> = service
            .list_sources()
            .expect("list sources")
            .into_iter()
            .map(|info| info.id)
            .collect();
        assert!(listed.contains(&sqlite_info.id), "busy sqlite source must remain listed");
        assert!(listed.contains(&json_info.id), "busy json source must remain listed");
        assert!(
            !sqlite_held.closing_cancel.load(AtomicOrdering::Relaxed),
            "sqlite closing_cancel must be rolled back"
        );
        assert!(
            !json_held.closing_cancel.load(AtomicOrdering::Relaxed),
            "json closing_cancel must be rolled back"
        );
        assert!(
            !service
                .get_query(&sql_query_id)
                .expect("sql query entry")
                .cancel
                .load(AtomicOrdering::Relaxed),
            "sql query cancel flag must be rolled back"
        );
        assert!(
            !service
                .get_query(&json_query_id)
                .expect("json query entry")
                .cancel
                .load(AtomicOrdering::Relaxed),
            "json query cancel flag must be rolled back"
        );

        let sql_res = service
            .execute_sql(&sqlite_info.id, "SELECT id, body FROM t ORDER BY id", 10)
            .expect("execute_sql after busy close");
        assert_eq!(sql_res.rows.len(), 2);
        let filtered = service
            .fetch(&json_query_id, None, 10)
            .expect("filtered in-memory query after busy close");
        assert_eq!(filtered.rows.len(), 1);
        let sql_page = service
            .fetch(&sql_query_id, None, 10)
            .expect("existing sql QueryId after busy close");
        assert_eq!(sql_page.rows.len(), 2);

        drop(sqlite_held);
        drop(json_held);

        let report = service
            .close_with_report(&sqlite_info.id)
            .expect("retry sqlite close");
        assert!(report.ok);
        assert!(
            !sqlite_copy_dir.exists(),
            "working copy must be removed after successful retry"
        );
        let json_report = service
            .close_with_report(&json_info.id)
            .expect("retry json close");
        assert!(json_report.ok);
    }

    #[test]
    fn r3_01_close_remove_dir_failure_preserves_state_and_allows_retry() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("r3_01_remove_fail.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create db");
            conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
                .expect("seed");
        }
        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let (copy_dir, copy_path) = {
            let source = service.get_source(&info.id).expect("source");
            (
                source.working_copy_dir.clone().expect("copy dir"),
                source.open_path.clone(),
            )
        };
        assert!(copy_path.is_file());

        #[cfg(windows)]
        let held_file = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                // FILE_SHARE_READ | FILE_SHARE_WRITE only (no FILE_SHARE_DELETE).
                .share_mode(0x1 | 0x2)
                .open(&copy_path)
                .expect("hold working copy file open")
        };
        #[cfg(unix)]
        let original_permissions = {
            use std::os::unix::fs::PermissionsExt;
            let permissions = std::fs::metadata(&copy_dir)
                .expect("copy dir metadata")
                .permissions();
            std::fs::set_permissions(&copy_dir, std::fs::Permissions::from_mode(0o500))
                .expect("make copy dir read-only");
            permissions
        };

        let err = service
            .close_with_report(&info.id)
            .expect_err("blocked working copy removal must fail");
        assert!(
            matches!(err, ServiceError::Io(_)),
            "expected Io error from failed working copy removal, got: {err:?}"
        );
        assert!(
            service
                .list_sources()
                .expect("list sources")
                .iter()
                .any(|source| source.id == info.id),
            "source must remain listed after working copy removal failure"
        );
        assert!(
            copy_dir.exists(),
            "working copy directory must remain after failed close"
        );

        #[cfg(windows)]
        drop(held_file);
        #[cfg(unix)]
        std::fs::set_permissions(&copy_dir, original_permissions)
            .expect("restore copy dir permissions");

        let report = service
            .close_with_report(&info.id)
            .expect("retry close must succeed after releasing blocker");
        assert!(report.ok);
        assert!(
            !copy_dir.exists(),
            "working copy directory must be completely removed"
        );
        assert!(!copy_path.exists(), "working copy file must be removed");
        assert!(
            service.list_sources().expect("list sources").is_empty(),
            "source must be removed after successful retry"
        );
    }

    #[test]
    fn r3_02_ephemeral_close_busy_queues_retry_and_cleans_up() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("r3_02_ephemeral.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create db");
            conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
                .expect("seed");
        }
        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open_ephemeral_sqlite_with_deadline(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
                Some(Instant::now() + Duration::from_secs(5)),
            )
            .expect("open ephemeral sqlite");
        let held = service.get_source(&info.id).expect("held source");
        let copy_dir = held
            .working_copy_dir
            .clone()
            .expect("ephemeral working copy dir");
        assert!(copy_dir.exists());

        let err = service
            .close_ephemeral_source_with_timeout(&info.id, Duration::from_millis(100))
            .expect_err("ephemeral close must report busy");
        assert!(
            matches!(err, ServiceError::Busy(_)),
            "expected Busy for ephemeral close, got: {err:?}"
        );
        {
            let pending = service
                .pending_ephemeral_cleanup
                .lock()
                .expect("pending cleanup lock");
            assert_eq!(pending.len(), 1, "busy ephemeral source must be queued once");
            assert!(
                pending.get(&info.id).is_some_and(|entry| entry.is_some()),
                "busy ephemeral source must be quarantined with its entry"
            );
        }
        assert!(
            !service
                .list_sources()
                .expect("list sources")
                .iter()
                .any(|source| source.id == info.id),
            "busy ephemeral source must not be visible via list_sources"
        );

        // A second busy attempt must deduplicate the pending queue entry.
        let err = service
            .close_ephemeral_source_with_timeout(&info.id, Duration::from_millis(50))
            .expect_err("second ephemeral close must still be busy");
        assert!(matches!(err, ServiceError::Busy(_)));
        {
            let pending = service
                .pending_ephemeral_cleanup
                .lock()
                .expect("pending cleanup lock");
            assert_eq!(
                pending.keys().filter(|id| *id == &info.id).count(),
                1,
                "pending queue must deduplicate repeated busy closes"
            );
        }

        drop(held);
        let remaining = service.retry_pending_ephemeral_cleanups();
        assert_eq!(remaining, 0, "pending ephemeral cleanup must drain to zero");
        assert!(
            !copy_dir.exists(),
            "ephemeral working copy must be removed after retry"
        );
        assert!(
            service.list_sources().expect("list sources").is_empty(),
            "retried ephemeral source must be unregistered"
        );
        assert!(
            service
                .pending_ephemeral_cleanup
                .lock()
                .expect("pending cleanup lock")
                .is_empty(),
            "pending cleanup queue must be empty after retry"
        );
    }

    #[test]
    fn r4_01_close_with_missing_original_does_not_leave_zombie_source() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let s1_path = work.path().join("r4_01_s1.txt");
        let s2_path = work.path().join("r4_01_s2.txt");
        std::fs::write(&s1_path, "source one content").expect("write s1");
        std::fs::write(&s2_path, "source two content").expect("write s2");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let s1 = service
            .open(
                &s1_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open s1");
        let s2 = service
            .open(
                &s2_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open s2");
        let s1_copy_dir = PathBuf::from(s1.working_copy_dir.clone().expect("s1 copy dir"));
        assert!(s1_copy_dir.exists());

        // Ensure background hashing has released its read handle before deleting
        // the original (required on Windows).
        service.wait_hash(&s1.id).expect("wait s1 hash");
        std::fs::remove_file(&s1_path).expect("delete s1 original");

        let err = service
            .close_with_report(&s1.id)
            .expect_err("close must fail when original is missing");
        assert!(
            matches!(err, ServiceError::NotFound(_)),
            "expected NotFound for missing original, got: {err:?}"
        );
        assert!(
            !s1_copy_dir.exists(),
            "s1 working copy must be cleaned up even though verify failed"
        );
        let listed: Vec<SourceId> = service
            .list_sources()
            .expect("list_sources must succeed")
            .into_iter()
            .map(|source| source.id)
            .collect();
        assert_eq!(listed, vec![s2.id.clone()], "only s2 should remain listed");
        assert_eq!(listed.len(), 1, "no zombie s1 source may remain");

        let second = service
            .close_with_report(&s1.id)
            .expect_err("closing s1 again must return NotFound");
        assert!(
            matches!(second, ServiceError::NotFound(_)),
            "expected NotFound on second close, got: {second:?}"
        );
        let _ = service.close_with_report(&s2.id);
    }

    #[test]
    fn r4_01_close_log_failure_does_not_leave_zombie_source() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let data_path = work.path().join("r4_01_log.txt");
        std::fs::write(&data_path, "log failure source").expect("write data");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &data_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let copy_dir = PathBuf::from(info.working_copy_dir.clone().expect("copy dir"));
        assert!(copy_dir.exists());

        let log_path = sidecar.path().join("sessions.jsonl");
        assert!(log_path.is_file(), "session log must exist after open");
        std::fs::remove_file(&log_path).expect("remove session log file");
        std::fs::create_dir(&log_path).expect("replace session log with directory");

        let err = service
            .close_with_report(&info.id)
            .expect_err("close must fail when close log cannot be appended");
        assert!(
            matches!(err, ServiceError::Io(_)),
            "expected Io error from unwritable session log, got: {err:?}"
        );
        assert!(
            !copy_dir.exists(),
            "working copy must be removed despite close log failure"
        );
        let listed = service
            .list_sources()
            .expect("list_sources must succeed after log failure");
        assert!(
            listed.is_empty(),
            "no zombie source may remain after close log failure: {listed:?}"
        );
    }

    #[cfg(feature = "sqlcipher")]
    #[test]
    fn r4_01_sqlcipher_remove_dir_failure_restores_sqlcipher_backend_and_allows_retry() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("r4_01_sqlcipher.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create sqlcipher db");
            conn.execute_batch(
                "PRAGMA key = 'r4-secret-key';
                 PRAGMA cipher_compatibility = 4;
                 CREATE TABLE secret (id INTEGER PRIMARY KEY, val TEXT);
                 INSERT INTO secret(val) VALUES ('cipher_ok_42');",
            )
            .expect("setup sqlcipher");
        }
        let params = SqlCipherParams {
            key: "r4-secret-key".to_string(),
            key_is_raw_hex: false,
            cipher_compatibility: Some(4),
            cipher_page_size: Some(4096),
            kdf_iter: Some(256_000),
            hmac_algorithm: None,
            kdf_algorithm: None,
        };
        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open_sqlcipher(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
                params,
            )
            .expect("open sqlcipher");
        let (copy_dir, copy_path) = {
            let source = service.get_source(&info.id).expect("source");
            (
                source.working_copy_dir.clone().expect("copy dir"),
                source.open_path.clone(),
            )
        };
        assert!(copy_path.is_file());

        #[cfg(windows)]
        let held_file = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                // FILE_SHARE_READ | FILE_SHARE_WRITE only (no FILE_SHARE_DELETE).
                .share_mode(0x1 | 0x2)
                .open(&copy_path)
                .expect("hold encrypted working copy file open")
        };
        #[cfg(unix)]
        let original_permissions = {
            use std::os::unix::fs::PermissionsExt;
            let permissions = std::fs::metadata(&copy_dir)
                .expect("copy dir metadata")
                .permissions();
            std::fs::set_permissions(&copy_dir, std::fs::Permissions::from_mode(0o500))
                .expect("make copy dir read-only");
            permissions
        };

        let err = service
            .close_with_report(&info.id)
            .expect_err("blocked encrypted working copy removal must fail");
        assert!(
            matches!(err, ServiceError::Io(_)),
            "expected Io error from failed removal, got: {err:?}"
        );
        assert!(
            service
                .list_sources()
                .expect("list sources")
                .iter()
                .any(|source| source.id == info.id),
            "SQLCipher source must remain listed after removal failure"
        );
        let sql = service
            .execute_sql(&info.id, "SELECT val FROM secret", 10)
            .expect("SQLCipher backend must be reopened after failed close");
        assert_eq!(sql.rows.len(), 1);
        assert!(
            matches!(&sql.rows[0].values[0], CellValue::Text(text) if text == "cipher_ok_42"),
            "unexpected SQLCipher query value: {:?}",
            sql.rows[0].values
        );

        #[cfg(windows)]
        drop(held_file);
        #[cfg(unix)]
        std::fs::set_permissions(&copy_dir, original_permissions)
            .expect("restore copy dir permissions");

        let report = service
            .close_with_report(&info.id)
            .expect("retry close must succeed after releasing blocker");
        assert!(report.ok);
        assert!(
            !copy_dir.exists(),
            "encrypted working copy directory must be completely removed"
        );
        assert!(
            service.list_sources().expect("list sources").is_empty(),
            "source must be removed after successful retry"
        );
    }

    #[test]
    fn r4_02_busy_close_cancels_running_search_and_allows_new_search_and_retry() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let bin_path = work.path().join("r4_02_search.bin");
        let mut payload = vec![0x5Au8; 512 * 1024];
        payload[1024..1034].copy_from_slice(b"OLD_SEARCH");
        payload[2048..2062].copy_from_slice(b"NEW_SEARCH_XYZ");
        std::fs::write(&bin_path, &payload).expect("write bin");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &bin_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let copy_dir = PathBuf::from(info.working_copy_dir.clone().expect("copy dir"));

        let old_sid = service
            .start_byte_search(
                &RawTarget::SourceMain(info.id.clone()),
                ByteSearchMode::Text {
                    pattern: "OLD_SEARCH".to_string(),
                    encodings: vec!["utf-8".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .expect("start old byte search");
        let held = service.get_source(&info.id).expect("held source");

        let err = service
            .close_with_report_with_timeout(&info.id, Duration::from_millis(100))
            .expect_err("busy close must fail while Arc is held");
        assert!(
            matches!(err, ServiceError::Busy(_)),
            "expected Busy from close_with_report_with_timeout, got: {err:?}"
        );

        let mut old_state = String::new();
        for _ in 0..200 {
            let status = service
                .search_status(&old_sid)
                .expect("old search status must remain queryable after busy rollback");
            old_state = status.state;
            if old_state != "running" {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            old_state == "cancelled" || old_state == "completed",
            "expected old search to be cancelled or completed, got: {old_state}"
        );
        assert!(
            service
                .list_sources()
                .expect("list sources")
                .iter()
                .any(|source| source.id == info.id),
            "source must be restored after busy rollback"
        );

        let new_sid = service
            .start_byte_search(
                &RawTarget::SourceMain(info.id.clone()),
                ByteSearchMode::Text {
                    pattern: "NEW_SEARCH_XYZ".to_string(),
                    encodings: vec!["utf-8".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .expect("start new byte search on restored source");
        let mut new_status = None;
        for _ in 0..200 {
            let status = service.search_status(&new_sid).expect("new search status");
            if status.state != "running" {
                new_status = Some(status);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let new_status = new_status.expect("new search should finish");
        assert_eq!(new_status.state, "completed");
        assert_eq!(new_status.hit_count, 1);
        let hits = service
            .search_hits(&new_sid, 0, 10)
            .expect("new search hits");
        assert_eq!(hits.rows.len(), 1);
        assert_eq!(hits.rows[0].offset, 2048);

        drop(held);
        let report = service
            .close_with_report(&info.id)
            .expect("retry close must succeed after releasing Arc");
        assert!(report.ok);
        assert!(
            !copy_dir.exists(),
            "working copy must be removed after successful retry"
        );
    }

    #[test]
    fn r5_02_wal_partial_removal_detaches_source_instead_of_reopening_stale_view() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("r5_02_wal.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create wal db");
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT);
                 INSERT INTO items VALUES (1, 'base');",
            )
            .expect("seed base");
            // Keep an uncheckpointed WAL frame by writing a second row with autocheckpoint=0.
            conn.execute("INSERT INTO items VALUES (2, 'wal-only')", [])
                .expect("seed wal row");
            // Open a second read transaction briefly or just copy while -wal exists on disk.
            let wal_src = db_path.with_file_name("r5_02_wal.db-wal");
            assert!(
                wal_src.is_file() && std::fs::metadata(&wal_src).expect("wal meta").len() > 0,
                "expected non-empty WAL companion next to original DB"
            );
            // Open the service while `conn` is still open so SQLite does not checkpoint on drop.
            let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
            let info = service
                .open(
                    &db_path.to_string_lossy(),
                    OpenMode::WorkingCopy { copy_dir: None },
                )
                .expect("open wal db");
            drop(conn);

            let copy_dir = {
                let source = service.get_source(&info.id).expect("source");
                source.working_copy_dir.clone().expect("copy dir")
            };
            let wal_copy = copy_dir.join("r5_02_wal.db-wal");
            assert!(wal_copy.is_file(), "working copy must include -wal companion");

            // Confirm both base and WAL rows are visible before close attempt.
            let before = service
                .execute_sql(&info.id, "SELECT count(*) FROM items", 10)
                .expect("query before close");
            assert_eq!(before.rows.len(), 1);
            assert_eq!(before.rows[0].values[0], CellValue::Int(2));

            // On Windows, holding a `zzz_locked.tmp` file inside `copy_dir` lets
            // `fs::remove_dir_all` delete `r5_02_wal.db` and `r5_02_wal.db-wal` first
            // before failing on the locked file (simulating a partial `remove_dir_all`).
            // On Unix, unlink `-wal` directly while leaving `copy_path` intact, then
            // make `copy_dir` read-only so `remove_dir_all` fails with main DB present
            // and `-wal` missing.
            #[cfg(windows)]
            let held_blocker = {
                use std::os::windows::fs::OpenOptionsExt;
                let blocker_path = copy_dir.join("zzz_locked.tmp");
                std::fs::OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .share_mode(0x1 | 0x2)
                    .open(&blocker_path)
                    .expect("hold blocker file open")
            };
            #[cfg(unix)]
            let original_permissions = {
                use std::os::unix::fs::PermissionsExt;
                std::fs::remove_file(&wal_copy).expect("simulate partial -wal deletion");
                let permissions = std::fs::metadata(&copy_dir)
                    .expect("copy dir metadata")
                    .permissions();
                std::fs::set_permissions(&copy_dir, std::fs::Permissions::from_mode(0o500))
                    .expect("make copy dir read-only");
                permissions
            };

            let err = service
                .close_with_report(&info.id)
                .expect_err("partial removal failure must return error");
            assert!(
                matches!(err, ServiceError::Io(_)),
                "expected Io error on partial removal, got: {err:?}"
            );
            assert!(
                err.to_string().contains("detached for deferred cleanup"),
                "expected explicit detached-for-cleanup message, got: {err}"
            );
            // Must NOT re-expose a stale WAL-missing source in `list_sources()`.
            assert!(
                service.list_sources().expect("list sources").is_empty(),
                "partially removed WAL source must be detached instead of reopened stale"
            );

            #[cfg(windows)]
            drop(held_blocker);
            #[cfg(unix)]
            std::fs::set_permissions(&copy_dir, original_permissions)
                .expect("restore copy dir permissions");

            // Deferred cleanup must remove the remaining directory cleanly.
            let remaining = service.retry_pending_ephemeral_cleanups();
            assert_eq!(remaining, 0, "deferred cleanup must remove partial copy dir");
            assert!(!copy_dir.exists(), "partial working copy dir must be deleted");
        }
    }
}
