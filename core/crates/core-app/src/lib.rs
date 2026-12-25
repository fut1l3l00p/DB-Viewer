//! Core service implementation for futileviewer (M1).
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
use futileviewer_byte_search::{
    search_bytes_with_progress, search_reader_with_progress, SearchOptions, SearchOutcome,
    SearchProgressCounters,
};
use futileviewer_evidence::{AuditChainReport, EvidenceManager};
use futileviewer_export::{export_rows_streaming, ExportProvenance};
use futileviewer_filter::ast::Expr;
use futileviewer_filter::{compile_sqlite_where, eval_row, CompiledWhere, DEFAULT_TZ_OFFSET_SECS};
use futileviewer_format_detect::detect_file;
use futileviewer_format_leveldb::{
    entries_to_rows as leveldb_entries_to_rows, leveldb_dataset_schema, leveldb_dataset_summary,
    parse_sstable_file,
};
use futileviewer_format_mmkv::{
    mmkv_dataset_schema, mmkv_dataset_summary, parse_mmkv_encrypted_file, parse_mmkv_file,
    records_to_rows as mmkv_records_to_rows, MmkvRecord,
};
use futileviewer_format_plist::{
    decode_bplist_bytes_to_nodes, flatten_plist_rows, parse_plist_file,
};
use futileviewer_format_protobuf::{
    decode_blob_chain, decode_protobuf_with_descriptor as pb_decode_with_descriptor,
    list_descriptor_messages as pb_list_descriptor_messages,
};
use futileviewer_format_sqlite::{
    build_page_table_map, build_page_table_map_with_pk, recover_deleted_report_targeted,
    sqlcipher_presets, RecoveredFragment, RecoveryReport, SqlCipherPreset, SqlitePageReader,
    SqliteSource,
};
use futileviewer_format_text::{
    build_text_line_index, flatten_json_rows, json_dataset_schema, json_dataset_summary,
    parse_json_tree, parse_recycle_bin_i, read_text_line_page, read_text_window_context,
    read_text_window_with_cancel, scan_text_lines_streaming, search_text_log_with_cancels,
    text_dataset_schema, text_dataset_summary, TextLineIndex,
};
use futileviewer_model::{
    FormatDetectionResult, PageAccess, PageData, PageSummary, ParserCapabilities,
};
use futileviewer_plugin_host::{
    builtin_profiles, discover_plugins, inspect_plugins as host_inspect_plugins, match_profiles,
    translate_offline, AppProfile, JsonRpcPluginClient, PluginInspectReport, PluginManifest,
    TranslateRequest, TranslateResponse, HOST_CAPABILITIES,
};
use futileviewer_service::{
    BlobRefId, ByteSearchHit, ByteSearchMode, Capabilities, CellValue, CountResult, DatasetId,
    DatasetKind, DatasetSchema, DatasetSummary, DecodeNode, ExportFormat, ExportOptions,
    ExportResult, ExtractedString, FieldSchema, FilterValidation, HashState, LocateResult,
    LogSearchMatch, LogSearchResult, OpenMode, PageResult, QueryId, QueryRequest, RawTarget,
    RegionSpan, RowData, SearchId, Service, ServiceError, SessionEvent, SortDir, SortSpec,
    SourceId, SourceInfo, SqlCipherParams, SqlQueryResult, TreeNode, VerifyReport, ViewMode,
};
use futileviewer_timestamp::{
    decode_f64 as ts_decode_f64, decode_i64 as ts_decode_i64, decode_uuid_timestamp,
    interpret_f64 as ts_interpret_f64, interpret_i64 as ts_interpret_i64, TimestampEpoch,
    DEFAULT_TZ_OFFSET_SECS as TS_DEFAULT_TZ_OFFSET_SECS,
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
const TEXT_STREAM_FILTER_RESUME_BATCH: usize = 1024;
const MAX_TEXT_SORT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TEXT_SORT_ROWS: usize = 500_000;
const MAX_EXTRACT_SCAN_BYTES: u32 = 16 * 1024 * 1024;
const MAX_EXTRACT_TEXT_CHARS: usize = 300;
const MAX_RECOVERY_PAGES: u32 = 1_000_000;
const MAX_RECOVERY_RESULTS: usize = 100_000;
const MAX_QUERY_LIMIT: u32 = 50_000;
const DEFAULT_SQL_CONSOLE_TIMEOUT: Duration = Duration::from_secs(30);
const KNOWN_SIBLING_DBS: &[&str] = &[
    "ContactsV2.sqlite",
    "BackedUpStorageDatabase.sqlite",
    "ChatStorage.sqlite",
    "CallHistory.storedata",
    "Photos.sqlite",
    "Manifest.db",
    "History",
    "Web Data",
    "Login Data",
    "Bookmarks",
    "Preferences",
    "mmsettings.db",
    "EnMicroMsg.db",
];

static NEXT_QUERY_ID: AtomicU64 = AtomicU64::new(1);

fn validate_query_limit(value: u32, label: &str) -> Result<(), ServiceError> {
    if value > MAX_QUERY_LIMIT {
        return Err(ServiceError::InvalidArgument(format!(
            "{label} ({value}) exceeds maximum allowed limit {MAX_QUERY_LIMIT}"
        )));
    }
    Ok(())
}

fn format_cell_short(cell: &CellValue) -> String {
    match cell {
        CellValue::Null => "NULL".to_string(),
        CellValue::Int(i) => i.to_string(),
        CellValue::Float(f) => format!("{f}"),
        CellValue::Text(s) => {
            if s.len() <= 140 {
                return s.clone();
            }
            if let Some((byte_idx, _)) = s.char_indices().nth(140) {
                let mut out = String::with_capacity(byte_idx + 3);
                out.push_str(&s[..byte_idx]);
                out.push('…');
                out
            } else {
                s.clone()
            }
        }
        CellValue::BlobRef {
            len, preview_hex, ..
        } => {
            if !preview_hex.is_empty() {
                let short = &preview_hex[..16.min(preview_hex.len())];
                format!("[BLOB {len} B · {short}]")
            } else {
                format!("[BLOB {len} B]")
            }
        }
    }
}

fn resolve_sqlite_companion_target(
    requested: &Path,
    mode: OpenMode,
) -> Result<(PathBuf, OpenMode), ServiceError> {
    let Some(file_name) = requested.file_name().and_then(|n| n.to_str()) else {
        return Ok((requested.to_path_buf(), mode));
    };
    let lower = file_name.to_ascii_lowercase();
    let suffix_len = if lower.ends_with("-wal") || lower.ends_with("-shm") {
        4
    } else if lower.ends_with("-journal") {
        8
    } else {
        return Ok((requested.to_path_buf(), mode));
    };
    if file_name.len() <= suffix_len {
        return Ok((requested.to_path_buf(), mode));
    }
    let base_name = &file_name[..file_name.len() - suffix_len];
    let candidate = requested.with_file_name(base_name);
    if !candidate.is_file() {
        return Ok((requested.to_path_buf(), mode));
    }
    // Confirm the sibling file is an actual SQLite database before auto-linking.
    let mut header = [0u8; 16];
    let is_sqlite = File::open(&candidate)
        .and_then(|mut f| f.read_exact(&mut header))
        .is_ok()
        && &header == b"SQLite format 3\0";
    if !is_sqlite {
        return Ok((requested.to_path_buf(), mode));
    }
    match mode {
        OpenMode::WorkingCopy { copy_dir } => Ok((candidate, OpenMode::WorkingCopy { copy_dir })),
        OpenMode::ZeroCopyImmutable => Err(ServiceError::Unsupported(
            "zero-copy immutable mode cannot auto-link/replay companion -wal/-shm/-journal \
             files into a merged view without creating a working copy; explicitly switch to \
             WorkingCopy mode or disable auto_link_companions"
                .to_string(),
        )),
    }
}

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
    Plist {
        tree: TreeNode,
        rows: Vec<RowData>,
    },
    Json {
        tree: TreeNode,
        rows: Vec<RowData>,
    },
    Text {
        label: String,
        rows: Vec<RowData>,
        schema: Option<DatasetSchema>,
        summary: Option<DatasetSummary>,
    },
    /// Large XML / text-log sources backed by a sparse on-disk line index.
    TextStream {
        label: String,
        index: TextLineIndex,
    },
    LevelDb {
        rows: Vec<RowData>,
    },
    Mmkv {
        rows: Vec<RowData>,
    },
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
    companions: Vec<String>,
    wal_size_bytes: Option<u64>,
    sibling_dbs: Vec<String>,
    closing_cancel: Arc<AtomicBool>,
    sqlcipher_params: Option<SqlCipherParams>,
    view_mode: RwLock<ViewMode>,
    backend: RwLock<Backend>,
}

struct QueryEntry {
    source_id: SourceId,
    dataset_id: DatasetId,
    sort: Vec<futileviewer_service::SortSpec>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct TextStreamCacheKey {
    source_id: SourceId,
    filter_key: String,
    sort_key: String,
}

struct TextStreamCacheEntry {
    key: TextStreamCacheKey,
    rows: Arc<Vec<RowData>>,
    type_mismatch_count: u64,
}

/// Single-entry materialized-row cache for sorted/filtered `TextStream`
/// queries, so pagination scans and sorts the text file only once.
struct TextStreamCache {
    entry: Option<TextStreamCacheEntry>,
}

impl TextStreamCache {
    fn new() -> Self {
        Self { entry: None }
    }

    fn get(&self, key: &TextStreamCacheKey) -> Option<(Arc<Vec<RowData>>, u64)> {
        self.entry
            .as_ref()
            .filter(|entry| &entry.key == key)
            .map(|entry| (Arc::clone(&entry.rows), entry.type_mismatch_count))
    }

    fn put(&mut self, key: TextStreamCacheKey, rows: Arc<Vec<RowData>>, type_mismatch_count: u64) {
        self.entry = Some(TextStreamCacheEntry {
            key,
            rows,
            type_mismatch_count,
        });
    }

    fn clear_source(&mut self, source_id: &SourceId) {
        if self
            .entry
            .as_ref()
            .is_some_and(|entry| &entry.key.source_id == source_id)
        {
            self.entry = None;
        }
    }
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
            if &entry.source_id == source_id && !entry.cancel.swap(true, AtomicOrdering::Relaxed) {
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

#[derive(Clone)]
struct WalHitContext {
    page_size: u32,
    page_to_table: HashMap<u32, String>,
}

fn read_wal_page_size(wal_path: &Path) -> Option<u32> {
    let mut file = File::open(wal_path).ok()?;
    let mut hdr = [0u8; 32];
    file.read_exact(&mut hdr).ok()?;
    let page_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if (512..=65536).contains(&page_size) && page_size.is_power_of_two() {
        Some(page_size)
    } else {
        None
    }
}

fn fill_wal_hit_metadata(wal_path: &Path, hits: &mut [ByteSearchHit], ctx: &WalHitContext) {
    let Ok(mut file) = File::open(wal_path) else {
        return;
    };
    let Ok(len) = file.metadata().map(|meta| meta.len()) else {
        return;
    };
    let stride = 24u64 + u64::from(ctx.page_size);
    for hit in hits {
        if hit.offset < 32 {
            continue;
        }
        let frame_index = (hit.offset - 32) / stride;
        let frame_start = 32 + frame_index * stride;
        if frame_start + 4 > len {
            continue;
        }
        let mut page_buf = [0u8; 4];
        if file.seek(SeekFrom::Start(frame_start)).is_ok() && file.read_exact(&mut page_buf).is_ok()
        {
            let page_number = u32::from_be_bytes(page_buf);
            hit.wal_frame = u32::try_from(frame_index + 1).ok();
            hit.page_number = Some(page_number);
            hit.table_name = ctx.page_to_table.get(&page_number).cloned();
        }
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
        self.draining
            .retain(|(_, done)| done.0.lock().map(|finished| !*finished).unwrap_or(false));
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
    text_stream_cache: Mutex<TextStreamCache>,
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
            text_stream_cache: Mutex::new(TextStreamCache::new()),
        })
    }

    /// Whether this binary was compiled with the `sqlcipher` feature enabled.
    pub fn supports_sqlcipher(&self) -> bool {
        futileviewer_format_sqlite::SQLCIPHER_ENABLED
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
        self.recover_deleted_report_filtered(source_id, max_pages, max_results, None)
    }

    /// Scan SQLite deleted-record regions with an optional case-insensitive
    /// server-side query filter and automatic page-to-table schema mapping.
    pub fn recover_deleted_report_filtered(
        &self,
        source_id: &SourceId,
        max_pages: u32,
        max_results: usize,
        query: Option<&str>,
    ) -> Result<RecoveryReport, ServiceError> {
        self.recover_deleted_report_targeted(source_id, max_pages, max_results, query, None, None)
    }

    /// Targeted recovery scan for a specific table (case-insensitive) and/or
    /// rowid, combined with optional case-insensitive query filtering.
    ///
    /// Target filtering is applied before the `max_results` budget so unrelated
    /// records cannot truncate out the requested tombstone.
    pub fn recover_deleted_report_targeted(
        &self,
        source_id: &SourceId,
        max_pages: u32,
        max_results: usize,
        query: Option<&str>,
        target_table: Option<&str>,
        target_rowid: Option<i64>,
    ) -> Result<RecoveryReport, ServiceError> {
        let max_pages = max_pages.clamp(1, MAX_RECOVERY_PAGES);
        let max_results = max_results.min(MAX_RECOVERY_RESULTS);
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "deleted-record recovery is currently supported for SQLite sources".to_string(),
            ));
        }
        let (table_map, pk_columns) = {
            let backend = read_lock(&source.backend, "backend")?;
            match &*backend {
                Backend::Sqlite(sqlite) => {
                    let live_pk_columns = sqlite.integer_primary_key_columns().unwrap_or_default();
                    let (table_map, overlay_pk_columns) = build_page_table_map_with_pk(
                        &source.open_path,
                        sqlite,
                        Some(source.closing_cancel.as_ref()),
                    );
                    // Overlay-discovered PK columns fill missing entries; live
                    // connection metadata stays authoritative when present.
                    let mut merged_pk_columns = overlay_pk_columns;
                    for (table, columns) in live_pk_columns {
                        merged_pk_columns.insert(table, columns);
                    }
                    (table_map, merged_pk_columns)
                }
                _ => (HashMap::new(), HashMap::new()),
            }
        };
        recover_deleted_report_targeted(
            &source.open_path,
            max_pages,
            max_results,
            query,
            target_table,
            target_rowid,
            Some(&table_map),
            Some(&pk_columns),
            Some(source.closing_cancel.as_ref()),
        )
    }

    /// Scan SQLite unallocated gaps, freeblocks, and freelist pages for deleted text fragments.
    pub fn recover_deleted(
        &self,
        source_id: &SourceId,
        max_pages: u32,
        max_results: usize,
    ) -> Result<Vec<RecoveredFragment>, ServiceError> {
        self.recover_deleted_report_filtered(source_id, max_pages, max_results, None)
            .map(|report| report.fragments)
    }

    /// Match built-in declarative App semantic profiles against an open SQLite source's tables.
    pub fn match_app_profiles(
        &self,
        source_id: &SourceId,
    ) -> Result<Vec<AppProfile>, ServiceError> {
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
            File(PathBuf, Option<WalHitContext>),
            Empty,
            Blob(Arc<SourceEntry>, BlobRefId),
        }
        let prepared = match target {
            RawTarget::SourceMain(id) => {
                let source = self.get_source(id)?;
                if let Ok(meta) = std::fs::metadata(&source.open_path) {
                    total_bytes.store(meta.len(), AtomicOrdering::Relaxed);
                }
                PreparedTarget::File(source.open_path.clone(), None)
            }
            RawTarget::SourceWal(id) => {
                let source = self.get_source(id)?;
                if source.wal_path.exists() {
                    if let Ok(meta) = std::fs::metadata(&source.wal_path) {
                        total_bytes.store(meta.len(), AtomicOrdering::Relaxed);
                    }
                    let wal_ctx = self.build_wal_hit_context(&source)?;
                    PreparedTarget::File(source.wal_path.clone(), wal_ctx)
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
            .name("futileviewer-byte-search".to_string())
            .spawn(move || {
                let _done_guard = SearchDoneGuard(worker_done);
                let options = SearchOptions::default();
                let counters = SearchProgressCounters {
                    scanned_bytes: Some(worker_scanned.as_ref()),
                    hit_count: Some(worker_hits.as_ref()),
                };
                let res: Result<SearchOutcome, ServiceError> = match prepared {
                    PreparedTarget::File(path, wal_ctx) => match File::open(&path) {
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
                                .map(|mut outcome| {
                                    if let Some(ctx) = wal_ctx.as_ref() {
                                        fill_wal_hit_metadata(&path, &mut outcome.hits, ctx);
                                    }
                                    outcome
                                })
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
        let searches_finished = search_wait_handles
            .iter()
            .all(|done| done.0.lock().map(|finished| *finished).unwrap_or(true));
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
                self.clear_text_stream_cache_for(source_id);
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
                    self.clear_text_stream_cache_for(source_id);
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
                            let reopened =
                                if let Some(params) = removed_source.sqlcipher_params.clone() {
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
                                Ok(sqlite) => {
                                    match write_lock(&removed_source.backend, "backend") {
                                        Ok(mut slot) => {
                                            *slot = Backend::Sqlite(sqlite);
                                            Ok(())
                                        }
                                        Err(lock_err) => Err(lock_err),
                                    }
                                }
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
                    self.clear_text_stream_cache_for(source_id);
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

    /// Fast process-exit close (N-07): cancel in-flight work, wait at most
    /// `drain_timeout`, remove the working copy and owner lease, and skip the
    /// synchronous full-file original-evidence rehash.
    pub fn close_fast_on_exit(&self, source_id: &SourceId) -> Result<(), ServiceError> {
        self.close_source_without_rehash(source_id, Duration::from_millis(500))
    }

    /// Close a source without calling `verify_original(..., true)` so process
    /// exit never blocks on re-hashing original evidence. Uses the evidence
    /// crate's non-rehashing fast-close path which also cancels any background
    /// hash worker, removes the working copy directory and owner lease, and
    /// unregisters the active evidence entry.
    ///
    /// N-25: the entire close budget is bounded by `total_timeout`: search/query
    /// draining, acquiring the backend write lock, and waiting for the cancelled
    /// background hash worker all share the same deadline.
    pub fn close_source_without_rehash(
        &self,
        source_id: &SourceId,
        total_timeout: Duration,
    ) -> Result<(), ServiceError> {
        let started_at = Instant::now();
        let deadline = started_at
            .checked_add(total_timeout)
            .unwrap_or_else(|| started_at + Duration::from_secs(24 * 60 * 60));
        let removed = {
            let mut map = write_lock(&self.sources, "sources")?;
            map.remove(source_id)
        };
        let Some(removed_source) = removed else {
            return Err(ServiceError::NotFound(format!(
                "evidence source is not open: {source_id}"
            )));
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

        for done in &search_wait_handles {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            wait_search_done(done, remaining);
        }
        while Arc::strong_count(&removed_source) > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }

        // Release backend file handles before deleting the working copy, but
        // never block indefinitely on a contending reader: retry briefly within
        // the shared deadline, then log and proceed with best-effort cleanup.
        let mut backend_busy_reason: Option<&'static str> = None;
        loop {
            match removed_source.backend.try_write() {
                Ok(mut backend) => {
                    *backend = Backend::Raw;
                    break;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    backend_busy_reason = Some("lock_poisoned");
                    break;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        backend_busy_reason = Some("deadline_expired");
                        break;
                    }
                    std::thread::sleep(remaining.min(Duration::from_millis(2)));
                }
            }
        }
        if let Some(reason) = backend_busy_reason {
            let mut meta = BTreeMap::new();
            meta.insert(
                "timeout_ms".to_string(),
                total_timeout.as_millis().to_string(),
            );
            meta.insert("reason".to_string(), reason.to_string());
            let _ = self.evidence.logger().log(
                Some(source_id.clone()),
                "close_fast_backend_busy",
                meta,
            );
        }

        let mut meta = BTreeMap::new();
        meta.insert("rehash_skipped".to_string(), "true".to_string());
        meta.insert(
            "reason".to_string(),
            "close_source_without_rehash".to_string(),
        );
        meta.insert(
            "drain_timeout_ms".to_string(),
            total_timeout.as_millis().to_string(),
        );
        let _ = self
            .evidence
            .logger()
            .log(Some(source_id.clone()), "close_fast_skip_rehash", meta);

        let remaining = deadline.saturating_duration_since(Instant::now());
        let close_result = self
            .evidence
            .close_evidence_fast_with_timeout(source_id, remaining);
        if close_result.is_err() && self.evidence.is_active(source_id) {
            let mut err_meta = BTreeMap::new();
            err_meta.insert(
                "error".to_string(),
                close_result
                    .as_ref()
                    .err()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            );
            if let Some(copy_dir) = &removed_source.working_copy_dir {
                err_meta.insert("path".to_string(), copy_dir.display().to_string());
            }
            let _ =
                self.evidence
                    .logger()
                    .log(Some(source_id.clone()), "close_fast_failed", err_meta);
            if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
                pending.insert(source_id.clone(), Some(removed_source));
            }
            return close_result;
        }
        self.cleanup_source_aux_state(source_id);
        drop(removed_source);
        close_result
    }

    fn remove_pending_ephemeral_cleanup(&self, source_id: &SourceId) {
        if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
            pending.remove(source_id);
        }
    }

    fn clear_text_stream_cache_for(&self, source_id: &SourceId) {
        if let Ok(mut cache) = self.text_stream_cache.lock() {
            cache.clear_source(source_id);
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
        self.clear_text_stream_cache_for(source_id);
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
        let searches_finished = search_wait_handles
            .iter()
            .all(|done| done.0.lock().map(|finished| *finished).unwrap_or(true));
        if Arc::strong_count(&removed_source) > 1 || !searches_finished {
            // R4-02: keep busy ephemeral sources quarantined in the internal
            // pending cleanup queue, never re-exposed via `list_sources()`.
            if let Ok(mut pending) = self.pending_ephemeral_cleanup.lock() {
                pending.insert(source_id.clone(), Some(removed_source));
            }
            let mut meta = BTreeMap::new();
            meta.insert(
                "timeout_ms".to_string(),
                drain_timeout.as_millis().to_string(),
            );
            let _ =
                self.evidence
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
            let _ =
                self.evidence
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

    /// Discover plugins together with optional `sha256` integrity verification and runtime probes.
    pub fn inspect_plugins(&self, plugins_dir: &Path) -> Vec<PluginInspectReport> {
        host_inspect_plugins(plugins_dir)
    }

    /// List fully-qualified message names inside a compiled `.binpb` `FileDescriptorSet`.
    pub fn list_protobuf_descriptor_messages(
        &self,
        descriptor_path: &Path,
    ) -> Result<Vec<String>, ServiceError> {
        let bytes = read_descriptor_bytes_bounded(descriptor_path)?;
        pb_list_descriptor_messages(&bytes).map_err(ServiceError::InvalidArgument)
    }

    /// Decode a BLOB target as Protobuf using a compiled `.binpb` `FileDescriptorSet`.
    pub fn decode_blob_with_descriptor(
        &self,
        target: &RawTarget,
        descriptor_path: &Path,
        message_name: &str,
    ) -> Result<Vec<DecodeNode>, ServiceError> {
        const MAX_DECODE_INPUT_BYTES: u64 = 16 * 1024 * 1024;
        let desc_bytes = read_descriptor_bytes_bounded(descriptor_path)?;
        let total_size = self.raw_size(target)?;
        if total_size > MAX_DECODE_INPUT_BYTES {
            return Err(ServiceError::InvalidArgument(format!(
                "BLOB size ({total_size} B) exceeds decode limit"
            )));
        }
        let bytes = match target {
            RawTarget::Blob(blob_id) => self.read_blob_bytes(blob_id)?,
            RawTarget::SourceMain(_) | RawTarget::SourceWal(_) => {
                let sz =
                    usize::try_from(total_size.min(MAX_DECODE_INPUT_BYTES)).unwrap_or(usize::MAX);
                self.raw_read(target, 0, sz)?
            }
        };
        pb_decode_with_descriptor(&bytes, &desc_bytes, message_name)
            .map(|n| vec![n])
            .map_err(ServiceError::InvalidArgument)
    }

    /// Validate an export target against every currently open evidence source,
    /// the append-only `sessions.jsonl` audit log, and the controlled sidecar/work
    /// directory tree (DS-01 / DS-02 / GLM-22).
    fn validate_export_target_all_sources(&self, output: &Path) -> Result<(), ServiceError> {
        validate_export_target_basic(output)?;
        let active_sources: Vec<Arc<SourceEntry>> = read_lock(&self.sources, "sources")?
            .values()
            .cloned()
            .collect();
        for source in &active_sources {
            validate_export_target(output, source)?;
        }
        validate_export_not_equal(
            output,
            self.evidence.logger().path(),
            "会话审计日志 (sessions.jsonl)",
        )?;
        validate_export_not_within_dir(output, self.evidence.sidecar_root(), "受控工作目录")?;
        Ok(())
    }

    /// Atomically export pre-serialized text bytes (e.g. timeline CSV/JSONL) after
    /// verifying `out_path` does not target any open evidence file, companion file,
    /// hardlink, symlink, or controlled working-copy directory (K-01).
    /// Returns the SHA-256 hex digest of the written export artifact.
    pub fn export_guarded_text(
        &self,
        out_path: &Path,
        content: &[u8],
        kind: &str,
    ) -> Result<String, ServiceError> {
        const MAX_GUARDED_EXPORT_BYTES: usize = 64 * 1024 * 1024;
        if content.len() > MAX_GUARDED_EXPORT_BYTES {
            return Err(ServiceError::InvalidArgument(format!(
                "export content exceeds {} MiB limit",
                MAX_GUARDED_EXPORT_BYTES / (1024 * 1024)
            )));
        }
        self.validate_export_target_all_sources(out_path)?;
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    ServiceError::Io(format!(
                        "failed to create export directory {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        // Re-validate after creating the parent directory, immediately before
        // the atomic write/rename.
        self.validate_export_target_all_sources(out_path)?;
        futileviewer_export::atomic_write_bytes(out_path, content)?;
        let sha256_hex = futileviewer_export::compute_file_sha256(out_path)?;
        let mut meta = std::collections::BTreeMap::new();
        meta.insert("kind".to_string(), kind.to_string());
        meta.insert("out_path".to_string(), out_path.display().to_string());
        meta.insert("bytes".to_string(), content.len().to_string());
        meta.insert("sha256".to_string(), sha256_hex.clone());
        let _ = self.evidence.logger().log(None, "guarded_export", meta);
        Ok(sha256_hex)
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
                let _ =
                    self.evidence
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
                self.open_ephemeral_sqlcipher_with_deadline(
                    db_path,
                    mode,
                    sc_params,
                    Some(deadline),
                )
                .map_err(|e| e.to_string())?
            } else {
                // R2-02: Lightweight 16-byte SQLite header pre-check before copying/parsing
                // so a plugin cannot force full JSON/plist/text parsing of a large non-SQLite file.
                let mut magic = [0u8; 16];
                let mut probe =
                    File::open(db_path).map_err(|e| format!("failed to open '{db_path}': {e}"))?;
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
        let nodes = decode_blob_chain_guarded(&bytes, max_depth).map_err(|e| e.to_string())?;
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
                supports_sqlcipher: futileviewer_format_sqlite::SQLCIPHER_ENABLED,
            },
            detection: Some(entry.detection.clone()),
            parser_capabilities: Some(entry.parser_capabilities.clone()),
            companions: entry.companions.clone(),
            wal_size_bytes: entry.wal_size_bytes,
            sibling_dbs: entry.sibling_dbs.clone(),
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

    fn build_wal_hit_context(
        &self,
        source: &SourceEntry,
    ) -> Result<Option<WalHitContext>, ServiceError> {
        if source.format != "sqlite" || !source.wal_path.exists() {
            return Ok(None);
        }
        let Some(page_size) = read_wal_page_size(&source.wal_path) else {
            return Ok(None);
        };
        let page_to_table = {
            let backend = read_lock(&source.backend, "backend")?;
            match &*backend {
                Backend::Sqlite(sqlite) => build_page_table_map(
                    &source.open_path,
                    sqlite,
                    Some(source.closing_cancel.as_ref()),
                )
                .into_iter()
                .map(|(page, (table, _columns))| (page, table))
                .collect(),
                _ => HashMap::new(),
            }
        };
        Ok(Some(WalHitContext {
            page_size,
            page_to_table,
        }))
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
    /// Open an evidence source with an explicit toggle for auto-linking SQLite
    /// companion files (`-wal`, `-shm`, `-journal`) to their sibling main database.
    pub fn open_with_options(
        &self,
        path: &str,
        mode: OpenMode,
        auto_link_companions: bool,
    ) -> Result<SourceInfo, ServiceError> {
        self.open_with_deadline(path, mode, None, auto_link_companions)
    }

    fn open_with_deadline(
        &self,
        path: &str,
        mode: OpenMode,
        deadline: Option<Instant>,
        auto_link_companions: bool,
    ) -> Result<SourceInfo, ServiceError> {
        if path.trim().is_empty() {
            return Err(ServiceError::InvalidArgument(
                "evidence path must not be empty".to_string(),
            ));
        }
        let requested_path = PathBuf::from(path);
        // Auto-link SQLite companion files (`-wal`, `-shm`, `-journal`) to their sibling
        // main database file when present in the same directory so users opening any of
        // the three files seamlessly inspect the merged MainWithWal view.
        let (original_path, effective_mode) = if auto_link_companions {
            resolve_sqlite_companion_target(&requested_path, mode)?
        } else {
            (requested_path, mode)
        };
        let prepared = self.evidence.open_evidence_with_deadline(
            &original_path,
            effective_mode.clone(),
            deadline,
        )?;
        let mode = effective_mode;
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
                    (
                        Backend::Sqlite(sqlite),
                        view_mode,
                        "sqlite".to_string(),
                        caps,
                    )
                })
            }
            "bplist00" | "xml_plist" => {
                let path_for_parse = prepared.open_path.clone();
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    parse_plist_file(&path_for_parse)
                }))
                .unwrap_or_else(|_| {
                    Err(ServiceError::Corrupt(format!(
                        "plist parser panicked while reading {}",
                        path_for_parse.display()
                    )))
                })
                .map(|tree| {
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
                })
            }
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
            "recycle_bin_i" => match parse_recycle_bin_i(&prepared.open_path) {
                Ok((rows, mut schema, mut summary)) => {
                    schema.source_id = source_id.clone();
                    summary.source_id = source_id.clone();
                    let caps = ParserCapabilities {
                        supports_tables: true,
                        supports_timestamp_hints: true,
                        ..ParserCapabilities::default()
                    };
                    Ok((
                        Backend::Text {
                            label: summary.name.clone(),
                            rows,
                            schema: Some(schema),
                            summary: Some(summary),
                        },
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
                    match build_text_line_index(&prepared.open_path, None, deadline) {
                        Ok(index) => {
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
                                Backend::TextStream { label, index },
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
            "mmkv" if detection.encryption.is_none() => {
                match parse_mmkv_file(&prepared.open_path) {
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
                }
            }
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
        let wal_size_bytes = detect_wal_size_bytes(&prepared.original_path, &prepared.open_path);
        let sibling_dbs = collect_sibling_dbs(&prepared.original_path);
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
            companions: prepared.copied_companions.clone(),
            wal_size_bytes,
            sibling_dbs,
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
        let detection = detect_file(&prepared.open_path).unwrap_or_else(|_| {
            futileviewer_format_detect::detect_bytes(&[], &[], 0, false, false)
        });
        let name = original_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| original_path.display().to_string());
        let wal_path = companion_path(&prepared.open_path, "-wal");
        let wal_size_bytes = detect_wal_size_bytes(&prepared.original_path, &prepared.open_path);
        let sibling_dbs = collect_sibling_dbs(&prepared.original_path);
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
            companions: prepared.copied_companions.clone(),
            wal_size_bytes,
            sibling_dbs,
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
        let detection = detect_file(&prepared.open_path).unwrap_or_else(|_| {
            futileviewer_format_detect::detect_bytes(&[], &[], 0, false, false)
        });
        let name = original_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| original_path.display().to_string());
        let wal_path = companion_path(&prepared.open_path, "-wal");
        let wal_size_bytes = detect_wal_size_bytes(&prepared.original_path, &prepared.open_path);
        let sibling_dbs = collect_sibling_dbs(&prepared.original_path);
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
            companions: prepared.copied_companions.clone(),
            wal_size_bytes,
            sibling_dbs,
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

    /// Stream a text/log source line-by-line for literal or regex matches.
    pub fn search_log(
        &self,
        source_id: &SourceId,
        query: &str,
        is_regex: bool,
        ignore_case: bool,
        strip_ansi: bool,
        max_results: u32,
    ) -> Result<LogSearchResult, ServiceError> {
        self.search_log_with_cancel(
            source_id,
            query,
            is_regex,
            ignore_case,
            strip_ansi,
            max_results,
            None,
        )
    }

    /// Stream a text/log source line-by-line with an optional caller-provided
    /// cancellation flag combined with the source close cancellation flag.
    #[allow(clippy::too_many_arguments)]
    pub fn search_log_with_cancel(
        &self,
        source_id: &SourceId,
        query: &str,
        is_regex: bool,
        ignore_case: bool,
        strip_ansi: bool,
        max_results: u32,
        cancel: Option<&AtomicBool>,
    ) -> Result<LogSearchResult, ServiceError> {
        let source = self.get_source(source_id)?;
        search_text_log_with_cancels(
            &source.open_path,
            query,
            is_regex,
            ignore_case,
            strip_ansi,
            max_results as usize,
            Some(source.closing_cancel.as_ref()),
            cancel,
        )
    }

    /// Read a context window of lines starting at an exact byte offset.
    pub fn read_log_window(
        &self,
        source_id: &SourceId,
        byte_offset: u64,
        line_no_hint: u64,
        max_lines: u32,
        strip_ansi: bool,
    ) -> Result<Vec<LogSearchMatch>, ServiceError> {
        let source = self.get_source(source_id)?;
        read_text_window_with_cancel(
            &source.open_path,
            byte_offset,
            line_no_hint,
            max_lines as usize,
            strip_ansi,
            Some(source.closing_cancel.as_ref()),
        )
    }

    /// Read `before_lines` + target line + `after_lines` context around an
    /// exact byte offset using a bounded backward scan for preceding lines.
    pub fn read_log_context(
        &self,
        source_id: &SourceId,
        byte_offset: u64,
        line_no_hint: u64,
        before_lines: u32,
        after_lines: u32,
        strip_ansi: bool,
    ) -> Result<Vec<LogSearchMatch>, ServiceError> {
        let source = self.get_source(source_id)?;
        read_text_window_context(
            &source.open_path,
            byte_offset,
            line_no_hint,
            before_lines,
            after_lines,
            strip_ansi,
            Some(source.closing_cancel.as_ref()),
        )
    }

    /// Extract printable string runs from raw bytes in ASCII, UTF-8, or UTF-16LE.
    pub fn extract_strings(
        &self,
        target: &RawTarget,
        encoding: &str,
        min_len: u32,
        max_results: u32,
        start_offset: u64,
        max_scan_bytes: u32,
    ) -> Result<Vec<ExtractedString>, ServiceError> {
        let normalized = match encoding.trim().to_ascii_lowercase().as_str() {
            "ascii" => "ascii",
            "utf-8" | "utf8" => "utf-8",
            "utf-16le" | "utf16le" => "utf-16le",
            "utf-16be" | "utf16be" => "utf-16be",
            other => {
                return Err(ServiceError::InvalidArgument(format!(
                    "unsupported string encoding '{other}' (expected ascii, utf-8, utf-16le, or utf-16be)"
                )));
            }
        };
        let min_len = min_len.clamp(2, 256) as usize;
        let max_results = max_results.clamp(1, 5000) as usize;
        let scan_len = max_scan_bytes.clamp(1, MAX_EXTRACT_SCAN_BYTES) as usize;
        let bytes = self.raw_read(target, start_offset, scan_len)?;
        Ok(extract_printable_strings(
            &bytes,
            start_offset,
            normalized,
            min_len,
            max_results,
        ))
    }

    /// Execute a read-only SQL console query with an optional caller cancel
    /// flag, combined with source-close cancellation and a bounded default
    /// 30-second deadline so slow queries cannot lock the connection forever.
    pub fn execute_sql_with_cancel(
        &self,
        source_id: &SourceId,
        sql: &str,
        limit: u32,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<SqlQueryResult, ServiceError> {
        let deadline = Instant::now() + DEFAULT_SQL_CONSOLE_TIMEOUT;
        self.execute_sql_internal(source_id, sql, limit, cancel, Some(deadline))
    }

    fn execute_sql_internal(
        &self,
        source_id: &SourceId,
        sql: &str,
        limit: u32,
        cancel: Option<Arc<AtomicBool>>,
        deadline: Option<Instant>,
    ) -> Result<SqlQueryResult, ServiceError> {
        validate_query_limit(limit, "SQL limit")?;
        let source = self.get_source(source_id)?;
        let mut result = {
            let backend = read_lock(&source.backend, "backend")?;
            match &*backend {
                Backend::Sqlite(sqlite) => sqlite.execute_readonly_sql_with_cancels_and_deadline(
                    sql,
                    limit,
                    32,
                    Some(source.closing_cancel.clone()),
                    cancel,
                    deadline,
                )?,
                _ => {
                    return Err(ServiceError::Unsupported(
                        "read-only SQL console is only supported for SQLite sources".to_string(),
                    ))
                }
            }
        };
        scope_row_blob_refs(source_id, &mut result.rows);
        self.register_blobs(source_id, &result.rows)?;
        Ok(result)
    }
}

impl Service for CoreService {
    fn open(&self, path: &str, mode: OpenMode) -> Result<SourceInfo, ServiceError> {
        self.open_with_deadline(path, mode, None, true)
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
            Backend::Json { rows, .. } => {
                Ok(vec![json_dataset_summary(source_id, rows.len() as u64)])
            }
            Backend::Text {
                label,
                rows,
                summary,
                ..
            } => {
                let summary = match summary {
                    Some(summary) => {
                        let mut summary = summary.clone();
                        summary.source_id = source_id.clone();
                        summary
                    }
                    None => text_dataset_summary(source_id, label, rows.len() as u64),
                };
                Ok(vec![summary])
            }
            Backend::TextStream { label, index } => Ok(vec![text_dataset_summary(
                source_id,
                label,
                index.total_lines,
            )]),
            Backend::LevelDb { rows } => {
                Ok(vec![leveldb_dataset_summary(source_id, rows.len() as u64)])
            }
            Backend::Mmkv { rows } => Ok(vec![mmkv_dataset_summary(source_id, rows.len() as u64)]),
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
            Backend::Text { schema, .. } => match schema {
                Some(schema) => {
                    let mut schema = schema.clone();
                    schema.source_id = source_id.clone();
                    Ok(schema)
                }
                None => Ok(text_dataset_schema(source_id)),
            },
            Backend::TextStream { .. } => Ok(text_dataset_schema(source_id)),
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
            | Backend::TextStream { .. }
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
        if let Some(page_size) = request.page_size {
            validate_query_limit(page_size, "page_size")?;
        }
        let source = self.get_source(&request.source_id)?;
        let schema = self.schema(&request.source_id, &request.dataset_id)?;
        let query_filter = match request.filter.as_deref() {
            Some(raw_filter) if !raw_filter.trim().is_empty() => {
                let tz_offset_secs = request.tz_offset_secs.unwrap_or(DEFAULT_TZ_OFFSET_SECS);
                let (expr, validation) = futileviewer_filter::validate_filter(raw_filter, &schema);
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
        validate_query_limit(n, "limit")?;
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
        let mut page = match &*backend {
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
            Backend::Text { rows, schema, .. } => {
                let text_schema = match schema {
                    Some(schema) => schema.clone(),
                    None => text_dataset_schema(&query.source_id),
                };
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
            Backend::TextStream { index, .. } => {
                let text_schema = text_dataset_schema(&query.source_id);
                fetch_text_stream(
                    &query.source_id,
                    index,
                    &text_schema,
                    query.filter.as_ref(),
                    cursor.as_deref(),
                    limit,
                    &query.sort,
                    Some(&query.cancel),
                    Some(&source.closing_cancel),
                    &self.text_stream_cache,
                )?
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
                None => {
                    fetch_in_memory_rows(&[], &raw_fields(), cursor.as_deref(), limit, &query.sort)?
                }
            },
        };
        drop(backend);
        scope_row_blob_refs(&query.source_id, &mut page.rows);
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
                None => sqlite.count_rows(&query.dataset_id, Some(query.cancel.clone()), None),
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
            Backend::TextStream { index, .. } => count_text_stream(
                index,
                query.filter.as_ref(),
                Some(&query.cancel),
                Some(&source.closing_cancel),
            ),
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
        let (_parsed, validation) = futileviewer_filter::validate_filter(expr, &schema);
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
                    let wal_ctx = self.build_wal_hit_context(&source)?;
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
                    let mut outcome = search_reader_with_progress(
                        &mut file,
                        len,
                        &mode,
                        &options,
                        Some(cancel.as_ref()),
                        Some(&counters),
                    )?;
                    if let Some(ctx) = wal_ctx.as_ref() {
                        fill_wal_hit_metadata(&source.wal_path, &mut outcome.hits, ctx);
                    }
                    Ok(outcome)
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
        // F-02 / DS-01: Enforce SHA-256 gate BEFORE scanning rows, and forbid
        // overwriting any open source's original/companion/working-copy paths,
        // audit log, or controlled sidecar/work directory.
        let sha256 = Some(self.evidence.ensure_hash_ready(&query.source_id)?);
        self.validate_export_target_all_sources(Path::new(&output_path))?;
        if matches!(format, ExportFormat::Csv) {
            let mut meta_os = std::ffi::OsString::from(&output_path);
            meta_os.push(".meta.json");
            self.validate_export_target_all_sources(Path::new(&meta_os))?;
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
        let text_stream_fast_index = {
            let backend = read_lock(&source.backend, "backend")?;
            match &*backend {
                Backend::TextStream { index, .. }
                    if query.sort.is_empty()
                        || (query.sort.len() == 1
                            && query.sort[0].field == "line_no"
                            && matches!(query.sort[0].dir, SortDir::Asc)) =>
                {
                    Some(index.clone())
                }
                _ => None,
            }
        };
        let result = if let Some(index) = text_stream_fast_index {
            // N-15: single-pass streaming export for line-ordered TextStream
            // queries, applying filters inline without O(pages × N) rescans.
            let filter_ref = query.filter.as_ref();
            let query_cancel = Some(query.cancel.as_ref());
            let source_cancel = Some(source.closing_cancel.as_ref());
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<RowData>, ServiceError>>(2);
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    let scan_result: Result<(), ServiceError> = (|| {
                        let mut batch: Vec<RowData> = Vec::with_capacity(STREAMING_SCAN_PAGE_SIZE);
                        let mut matched_count = 0usize;
                        scan_text_lines_streaming(&index, query_cancel, |_line_no, row| {
                            if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
                            {
                                return Err(ServiceError::Cancelled(
                                    "text stream export cancelled".to_string(),
                                ));
                            }
                            if let Some(filter) = filter_ref {
                                if !eval_row(
                                    &filter.expr,
                                    &row,
                                    &filter.schema,
                                    filter.tz_offset_secs,
                                )
                                .matched
                                {
                                    return Ok(true);
                                }
                            }
                            if matched_count >= max_rows {
                                if has_explicit_limit {
                                    return Ok(false);
                                }
                                return Err(ServiceError::InvalidArgument(format!(
                                    "export exceeds the maximum of {MAX_EXPORT_ROWS} rows"
                                )));
                            }
                            matched_count = matched_count.saturating_add(1);
                            batch.push(row);
                            if batch.len() >= STREAMING_SCAN_PAGE_SIZE {
                                let chunk = std::mem::replace(
                                    &mut batch,
                                    Vec::with_capacity(STREAMING_SCAN_PAGE_SIZE),
                                );
                                if tx.send(Ok(chunk)).is_err() {
                                    return Ok(false);
                                }
                            }
                            if has_explicit_limit && matched_count >= max_rows {
                                return Ok(false);
                            }
                            Ok(true)
                        })?;
                        if !batch.is_empty() {
                            let _ = tx.send(Ok(batch));
                        }
                        Ok(())
                    })();
                    if let Err(err) = scan_result {
                        let _ = tx.send(Err(err));
                    }
                });
                self.validate_export_target_all_sources(Path::new(&output_path))?;
                if matches!(format, ExportFormat::Csv) {
                    let mut meta_os = std::ffi::OsString::from(&output_path);
                    meta_os.push(".meta.json");
                    self.validate_export_target_all_sources(Path::new(&meta_os))?;
                }
                export_rows_streaming(
                    Path::new(&output_path),
                    format,
                    &schema,
                    rx,
                    &options,
                    &provenance,
                    |blob_id| self.read_blob_bytes_bounded(blob_id, MAX_EXPORT_BLOB_BYTES),
                )
            })?
        } else {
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
            self.validate_export_target_all_sources(Path::new(&output_path))?;
            if matches!(format, ExportFormat::Csv) {
                let mut meta_os = std::ffi::OsString::from(&output_path);
                meta_os.push(".meta.json");
                self.validate_export_target_all_sources(Path::new(&meta_os))?;
            }
            export_rows_streaming(
                Path::new(&output_path),
                format,
                &schema,
                page_iter,
                &options,
                &provenance,
                |blob_id| self.read_blob_bytes_bounded(blob_id, MAX_EXPORT_BLOB_BYTES),
            )?
        };
        let mut meta = BTreeMap::new();
        meta.insert(
            "format".to_string(),
            export_format_label(&result.format).to_string(),
        );
        meta.insert("path".to_string(), result.path.clone());
        meta.insert("row_count".to_string(), result.row_count.to_string());
        meta.insert(
            "bytes_written".to_string(),
            result.bytes_written.to_string(),
        );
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

    fn read_page(&self, source_id: &SourceId, page_number: u32) -> Result<PageData, ServiceError> {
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
        let deadline = Instant::now() + DEFAULT_SQL_CONSOLE_TIMEOUT;
        self.execute_sql_internal(source_id, sql, limit, None, Some(deadline))
    }

    fn lookup_tombstone_live_row(
        &self,
        source_id: &SourceId,
        entity_id: Option<i64>,
        entity_pk: i64,
        resolved_table: Option<&str>,
    ) -> Result<futileviewer_service::TombstoneLiveRow, ServiceError> {
        let source = self.get_source(source_id)?;
        if source.format != "sqlite" {
            return Err(ServiceError::Unsupported(
                "tombstone live row lookup is only supported for SQLite sources".to_string(),
            ));
        }
        let deadline = Instant::now() + DEFAULT_SQL_CONSOLE_TIMEOUT;
        let mut table = resolved_table.map(str::to_string);
        if table.is_none() {
            if let Some(entity_id) = entity_id {
                // `entity_id` is a strict i64, so formatting it cannot inject SQL.
                let sql =
                    format!("SELECT Z_NAME FROM Z_PRIMARYKEY WHERE Z_ENT = {entity_id} LIMIT 1");
                if let Ok(result) =
                    self.execute_sql_internal(source_id, &sql, 1, None, Some(deadline))
                {
                    if let Some(first_row) = result.rows.first() {
                        if let Some(CellValue::Text(name)) = first_row.values.first() {
                            table = Some(format!("Z{}", name.to_uppercase()));
                        }
                    }
                }
            }
        }
        let Some(table_name) = table.clone() else {
            return Ok((None, None));
        };
        if table_name.is_empty()
            || !table_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Ok((table, None));
        }
        let sql = format!("SELECT * FROM \"{table_name}\" WHERE Z_PK = {entity_pk} LIMIT 1");
        let Ok(result) = self.execute_sql_internal(source_id, &sql, 1, None, Some(deadline)) else {
            return Ok((table, None));
        };
        let Some(row) = result.rows.first() else {
            return Ok((table, None));
        };
        let pairs: Vec<(String, String)> = result
            .columns
            .iter()
            .enumerate()
            .filter_map(|(i, column)| {
                let value = row.values.get(i)?;
                if matches!(value, CellValue::Null) {
                    None
                } else {
                    Some((column.clone(), format_cell_short(value)))
                }
            })
            .take(24)
            .collect();
        if pairs.is_empty() {
            Ok((table, None))
        } else {
            Ok((table, Some(pairs)))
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
        let page_no_u32 = u32::try_from(page_num).map_err(|_| {
            ServiceError::InvalidArgument("offset exceeds u32 page range".to_string())
        })?;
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
                let sz =
                    usize::try_from(total_size.min(MAX_DECODE_INPUT_BYTES)).unwrap_or(usize::MAX);
                self.raw_read(target, 0, sz)?
            }
        };
        let bounded_depth = max_depth.clamp(1, 8) as usize;
        if bytes.len() >= 8 && &bytes[..8] == b"bplist00" {
            // Prefer NSKeyedArchiver CF$UID dereferencing when archive marker is present.
            if bytes.windows(15).any(|w| w == b"NSKeyedArchiver") {
                let nodes = decode_blob_chain_guarded(&bytes, bounded_depth)?;
                if nodes.iter().any(|n| n.kind == "nskeyedarchiver") {
                    return Ok(nodes);
                }
            }
            let parsed_bplist = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                decode_bplist_bytes_to_nodes(&bytes)
            }));
            match parsed_bplist {
                Ok(Ok(nodes)) => return Ok(nodes),
                Ok(Err(err)) => {
                    let message = err.to_string();
                    let mut nodes = decode_blob_chain_guarded(&bytes, bounded_depth)?;
                    nodes.insert(
                        0,
                        DecodeNode {
                            kind: "warning".to_string(),
                            label: "bplist decode error".to_string(),
                            offset: 0,
                            len: bytes.len() as u64,
                            preview: Some(message.clone()),
                            value: Some(message),
                            children: Vec::new(),
                        },
                    );
                    return Ok(nodes);
                }
                Err(_) => {
                    return Err(ServiceError::Corrupt(
                        "plist decoder panicked while decoding bplist00 bytes".to_string(),
                    ));
                }
            }
        }
        decode_blob_chain_guarded(&bytes, bounded_depth)
    }
}

fn decode_blob_chain_guarded(
    bytes: &[u8],
    max_depth: usize,
) -> Result<Vec<DecodeNode>, ServiceError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decode_blob_chain(bytes, max_depth)
    })) {
        Ok(nodes) => Ok(nodes),
        Err(_) => Err(ServiceError::Corrupt(
            "blob decoder panicked while decoding payload".to_string(),
        )),
    }
}

impl Drop for CoreService {
    fn drop(&mut self) {
        let _ = self.retry_pending_ephemeral_cleanups();
    }
}

fn decode_hex_str(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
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

fn read_descriptor_bytes_bounded(descriptor_path: &Path) -> Result<Vec<u8>, ServiceError> {
    use std::io::Read as _;
    const MAX_DESCRIPTOR_BYTES: u64 = 16 * 1024 * 1024;
    let file = std::fs::File::open(descriptor_path).map_err(|e| {
        ServiceError::Io(format!(
            "failed to open descriptor file {}: {e}",
            descriptor_path.display()
        ))
    })?;
    let mut buf = Vec::new();
    file.take(MAX_DESCRIPTOR_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            ServiceError::Io(format!(
                "failed to read descriptor file {}: {e}",
                descriptor_path.display()
            ))
        })?;
    if buf.len() as u64 > MAX_DESCRIPTOR_BYTES {
        return Err(ServiceError::InvalidArgument(format!(
            "descriptor file exceeds {} MiB limit",
            MAX_DESCRIPTOR_BYTES / (1024 * 1024)
        )));
    }
    Ok(buf)
}

/// Purely lexical path normalization: resolves `.`/`..` segments even when the
/// intermediate path does not exist. Leading relative `..` segments are kept so
/// callers can explicitly reject relative escape attempts.
fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(Path::new(std::path::MAIN_SEPARATOR_STR)),
            Component::CurDir => {}
            Component::ParentDir => {
                let last_is_normal = matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                );
                if last_is_normal {
                    normalized.pop();
                } else {
                    let at_root = matches!(
                        normalized.components().next_back(),
                        Some(Component::RootDir) | Some(Component::Prefix(_))
                    );
                    if !at_root {
                        normalized.push("..");
                    }
                }
            }
            Component::Normal(segment) => normalized.push(segment),
        }
    }
    if normalized.as_os_str().is_empty() {
        normalized.push(".");
    }
    normalized
}

fn canonicalize_with_deepest_existing_ancestor(lexical: &Path) -> PathBuf {
    let mut cursor = lexical.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(&cursor) {
            let mut result = canonical;
            for segment in suffix.iter().rev() {
                result.push(segment);
            }
            return result;
        }
        let Some(name) = cursor.file_name().map(std::ffi::OsStr::to_os_string) else {
            return lexical.to_path_buf();
        };
        suffix.push(name);
        cursor.pop();
        if cursor.as_os_str().is_empty() {
            return lexical.to_path_buf();
        }
    }
}

fn normalize_path_for_compare_checked(path: &Path) -> Result<PathBuf, ServiceError> {
    let lexical = lexical_normalize_path(path);
    if matches!(
        lexical.components().next(),
        Some(std::path::Component::ParentDir)
    ) {
        return Err(ServiceError::PermissionDenied(format!(
            "导出路径禁止通过前导 '..' 相对路径逃逸: {}",
            path.display()
        )));
    }
    Ok(canonicalize_with_deepest_existing_ancestor(&lexical))
}

fn normalize_path_for_compare(path: &Path) -> PathBuf {
    let lexical = lexical_normalize_path(path);
    canonicalize_with_deepest_existing_ancestor(&lexical)
}

fn path_component_eq(a: std::path::Component<'_>, b: std::path::Component<'_>) -> bool {
    #[cfg(windows)]
    {
        a.as_os_str().to_string_lossy().to_lowercase()
            == b.as_os_str().to_string_lossy().to_lowercase()
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn paths_equal_normalized(a: &Path, b: &Path) -> bool {
    let mut left = a.components();
    let mut right = b.components();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(lhs), Some(rhs)) if path_component_eq(lhs, rhs) => {}
            _ => return false,
        }
    }
}

fn path_is_within_dir_platform(path: &Path, dir: &Path) -> bool {
    let mut path_components = path.components();
    for dir_component in dir.components() {
        match path_components.next() {
            Some(path_component) if path_component_eq(path_component, dir_component) => {}
            _ => return false,
        }
    }
    true
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    if a.exists() && b.exists() && same_file::is_same_file(a, b).unwrap_or(false) {
        return true;
    }
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    paths_equal_normalized(&na, &nb)
}

fn validate_export_target_basic(output: &Path) -> Result<(), ServiceError> {
    if output.as_os_str().is_empty() || output.file_name().is_none() {
        return Err(ServiceError::InvalidArgument(format!(
            "导出路径必须指向具体文件: {}",
            output.display()
        )));
    }
    if output.is_dir() {
        return Err(ServiceError::InvalidArgument(format!(
            "导出路径不能指向目录: {}",
            output.display()
        )));
    }
    let _ = normalize_path_for_compare_checked(output)?;
    Ok(())
}

fn validate_export_not_equal(output: &Path, guard: &Path, label: &str) -> Result<(), ServiceError> {
    if paths_equal_platform(output, guard) {
        return Err(ServiceError::PermissionDenied(format!(
            "导出路径禁止覆盖{label}: {}",
            output.display()
        )));
    }
    Ok(())
}

fn validate_export_not_within_dir(
    output: &Path,
    dir: &Path,
    label: &str,
) -> Result<(), ServiceError> {
    let normalized_output = normalize_path_for_compare_checked(output)?;
    let normalized_dir =
        normalize_path_for_compare_checked(dir).unwrap_or_else(|_| normalize_path_for_compare(dir));
    if path_is_within_dir_platform(&normalized_output, &normalized_dir) {
        return Err(ServiceError::PermissionDenied(format!(
            "导出路径禁止写入{label}: {}",
            output.display()
        )));
    }
    Ok(())
}

fn validate_export_target(output: &Path, source: &SourceEntry) -> Result<(), ServiceError> {
    validate_export_target_basic(output)?;
    let mut protected = Vec::new();
    let mut bases = vec![
        source.original_path.clone(),
        source.open_path.clone(),
        source.wal_path.clone(),
    ];
    for sibling in &source.sibling_dbs {
        bases.push(PathBuf::from(sibling));
    }
    for base in &bases {
        protected.push(base.clone());
        for suffix in ["-wal", "-shm", "-journal", ".crc"] {
            protected.push(companion_path(base, suffix));
        }
    }
    if let Some(copy_dir) = &source.working_copy_dir {
        for companion in &source.companions {
            protected.push(copy_dir.join(companion));
        }
    }
    for guard in &protected {
        validate_export_not_equal(output, guard, "原始检材、伴生文件或工作副本")?;
    }
    if let Some(copy_dir) = &source.working_copy_dir {
        validate_export_not_within_dir(output, copy_dir, "受控工作副本目录")?;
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

fn detect_wal_size_bytes(original_path: &Path, open_path: &Path) -> Option<u64> {
    for candidate in [
        companion_path(original_path, "-wal"),
        companion_path(open_path, "-wal"),
    ] {
        if let Ok(metadata) = std::fs::metadata(&candidate) {
            if metadata.is_file() && metadata.len() > 0 {
                return Some(metadata.len());
            }
        }
    }
    None
}

fn sibling_parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn scoped_blob_id(source_id: &SourceId, id: &BlobRefId) -> BlobRefId {
    let prefix = format!("{}::", source_id.as_str());
    if id.as_str().starts_with(&prefix) {
        id.clone()
    } else {
        BlobRefId::new(format!("{prefix}{}", id.as_str()))
    }
}

fn scope_row_blob_refs(source_id: &SourceId, rows: &mut [RowData]) {
    for row in rows {
        for value in &mut row.values {
            if let CellValue::BlobRef { id, .. } = value {
                *id = scoped_blob_id(source_id, id);
            }
        }
    }
}

fn collect_sibling_dbs(original_path: &Path) -> Vec<String> {
    let parent = sibling_parent_dir(original_path);
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || paths_equal_platform(&path, original_path) {
            continue;
        }
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if KNOWN_SIBLING_DBS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
        {
            found.push(path.display().to_string());
        }
    }
    found.sort_by(|left, right| {
        left.to_ascii_lowercase()
            .cmp(&right.to_ascii_lowercase())
            .then_with(|| left.cmp(right))
    });
    found
}

struct ExtractRun {
    byte_offset: usize,
    byte_len: usize,
    char_count: usize,
    text: String,
    truncated: bool,
}

impl ExtractRun {
    fn new(byte_offset: usize) -> Self {
        Self {
            byte_offset,
            byte_len: 0,
            char_count: 0,
            text: String::new(),
            truncated: false,
        }
    }

    fn push(&mut self, ch: char, width: usize) {
        self.byte_len = self.byte_len.saturating_add(width);
        self.char_count = self.char_count.saturating_add(1);
        if self.char_count <= MAX_EXTRACT_TEXT_CHARS {
            self.text.push(ch);
        } else {
            self.truncated = true;
        }
    }
}

fn flush_extract_run(
    out: &mut Vec<ExtractedString>,
    encoding: &str,
    base_offset: u64,
    run: &mut Option<ExtractRun>,
    min_len: usize,
    max_results: usize,
) {
    let Some(state) = run.take() else {
        return;
    };
    if state.char_count < min_len || out.len() >= max_results {
        return;
    }
    out.push(ExtractedString {
        offset: base_offset.saturating_add(state.byte_offset as u64),
        len: state.byte_len,
        encoding: encoding.to_string(),
        text: state.text,
        truncated: state.truncated,
    });
}

fn decode_utf8_at(bytes: &[u8], index: usize) -> Option<(char, usize)> {
    let first = *bytes.get(index)?;
    let width = if first < 0x80 {
        1
    } else if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let end = index.checked_add(width)?;
    let slice = bytes.get(index..end)?;
    let decoded = std::str::from_utf8(slice).ok()?;
    let ch = decoded.chars().next()?;
    Some((ch, width))
}

/// Whether a UTF-16 code unit belongs to a printable range.
///
/// Surrogate units (`0xD800..=0xDFFF`) are flagged here so the caller can
/// form a valid high+low surrogate pair and emit the decoded scalar value;
/// unpaired surrogates are rejected by `char::from_u32`.
fn is_printable_utf16_unit(unit: u16) -> bool {
    matches!(
        unit,
        0x0009
            | 0x0020..=0x007E
            | 0x00A0..=0x00FF
            | 0x0400..=0x04FF
            | 0x2000..=0x206F
            | 0x3000..=0x303F
            | 0x3040..=0x30FF
            | 0x4E00..=0x9FFF
            | 0xD800..=0xDFFF
            | 0xFF00..=0xFFEF
    )
}

fn is_high_surrogate(unit: u16) -> bool {
    (0xD800..=0xDBFF).contains(&unit)
}

fn is_low_surrogate(unit: u16) -> bool {
    (0xDC00..=0xDFFF).contains(&unit)
}

fn decode_surrogate_pair(high: u16, low: u16) -> Option<char> {
    if !is_high_surrogate(high) || !is_low_surrogate(low) {
        return None;
    }
    let code_point = 0x10000 + ((u32::from(high) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
    char::from_u32(code_point)
}

fn decode_utf16_unit(bytes: &[u8], index: usize, big_endian: bool) -> Option<u16> {
    let pair = bytes.get(index..index.checked_add(2)?)?;
    Some(if big_endian {
        u16::from_be_bytes([pair[0], pair[1]])
    } else {
        u16::from_le_bytes([pair[0], pair[1]])
    })
}

#[allow(clippy::too_many_arguments)]
fn extract_utf16_printable(
    bytes: &[u8],
    start_offset: u64,
    encoding: &str,
    big_endian: bool,
    min_len: usize,
    max_results: usize,
    out: &mut Vec<ExtractedString>,
) {
    let mut run: Option<ExtractRun> = None;
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if out.len() >= max_results {
            break;
        }
        let Some(unit) = decode_utf16_unit(bytes, index, big_endian) else {
            break;
        };
        if is_high_surrogate(unit) {
            if let Some(low) = decode_utf16_unit(bytes, index + 2, big_endian) {
                if let Some(ch) = decode_surrogate_pair(unit, low) {
                    run.get_or_insert_with(|| ExtractRun::new(index))
                        .push(ch, 4);
                    index = index.saturating_add(4);
                    continue;
                }
            }
        }
        if is_printable_utf16_unit(unit) {
            match char::from_u32(u32::from(unit)) {
                Some(ch) => {
                    run.get_or_insert_with(|| ExtractRun::new(index))
                        .push(ch, 2);
                }
                None => {
                    flush_extract_run(out, encoding, start_offset, &mut run, min_len, max_results)
                }
            }
        } else {
            flush_extract_run(out, encoding, start_offset, &mut run, min_len, max_results);
        }
        index = index.saturating_add(2);
    }
    flush_extract_run(out, encoding, start_offset, &mut run, min_len, max_results);
}

fn extract_printable_strings(
    bytes: &[u8],
    start_offset: u64,
    encoding: &str,
    min_len: usize,
    max_results: usize,
) -> Vec<ExtractedString> {
    let mut out = Vec::new();
    let mut run: Option<ExtractRun> = None;
    match encoding {
        "ascii" => {
            for (index, &byte) in bytes.iter().enumerate() {
                if out.len() >= max_results {
                    break;
                }
                let printable = (0x20..=0x7E).contains(&byte) || byte == b'\t';
                if printable {
                    let ch = byte as char;
                    run.get_or_insert_with(|| ExtractRun::new(index))
                        .push(ch, 1);
                } else {
                    flush_extract_run(
                        &mut out,
                        encoding,
                        start_offset,
                        &mut run,
                        min_len,
                        max_results,
                    );
                }
            }
            flush_extract_run(
                &mut out,
                encoding,
                start_offset,
                &mut run,
                min_len,
                max_results,
            );
        }
        "utf-8" => {
            let mut index = 0usize;
            while index < bytes.len() {
                if out.len() >= max_results {
                    break;
                }
                if let Some((ch, width)) = decode_utf8_at(bytes, index) {
                    let printable = !ch.is_control() || ch == '\t';
                    if printable {
                        run.get_or_insert_with(|| ExtractRun::new(index))
                            .push(ch, width);
                    } else {
                        flush_extract_run(
                            &mut out,
                            encoding,
                            start_offset,
                            &mut run,
                            min_len,
                            max_results,
                        );
                    }
                    index = index.saturating_add(width);
                } else {
                    flush_extract_run(
                        &mut out,
                        encoding,
                        start_offset,
                        &mut run,
                        min_len,
                        max_results,
                    );
                    index = index.saturating_add(1);
                }
            }
            flush_extract_run(
                &mut out,
                encoding,
                start_offset,
                &mut run,
                min_len,
                max_results,
            );
        }
        "utf-16le" => {
            extract_utf16_printable(
                bytes,
                start_offset,
                encoding,
                false,
                min_len,
                max_results,
                &mut out,
            );
        }
        "utf-16be" => {
            extract_utf16_printable(
                bytes,
                start_offset,
                encoding,
                true,
                min_len,
                max_results,
                &mut out,
            );
        }
        _ => {}
    }
    out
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

fn text_stream_cancelled(
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
) -> bool {
    query_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
        || source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
}

fn text_stream_sort_limit_error() -> ServiceError {
    ServiceError::Unsupported(
        "大文本文件（>64 MiB 或 >50 万行）不支持按内容全量排序，请按行号浏览或先使用日志检索/过滤"
            .to_string(),
    )
}

fn collect_text_stream_rows(
    index: &TextLineIndex,
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
) -> Result<Vec<RowData>, ServiceError> {
    if index.file_size > MAX_TEXT_SORT_BYTES {
        return Err(text_stream_sort_limit_error());
    }
    let mut rows = Vec::new();
    let mut retained_text_bytes = 0usize;
    scan_text_lines_streaming(index, query_cancel, |_line_no, row| {
        if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
            return Err(ServiceError::Cancelled(
                "text stream query cancelled".to_string(),
            ));
        }
        if rows.len() >= MAX_TEXT_SORT_ROWS {
            return Err(text_stream_sort_limit_error());
        }
        let row_bytes = row
            .values
            .iter()
            .map(|value| match value {
                CellValue::Text(text) => text.len(),
                _ => 0,
            })
            .sum::<usize>();
        retained_text_bytes = retained_text_bytes.saturating_add(row_bytes);
        if retained_text_bytes > MAX_TEXT_SORT_BYTES as usize {
            return Err(text_stream_sort_limit_error());
        }
        rows.push(row);
        Ok(true)
    })?;
    Ok(rows)
}

fn text_stream_filter_key(filter: Option<&QueryFilter>) -> String {
    match filter {
        Some(filter) => format!("{}|{}", filter.raw, filter.tz_offset_secs),
        None => String::new(),
    }
}

fn text_stream_sort_key(sort: &[SortSpec]) -> String {
    let mut key = String::new();
    for spec in sort {
        key.push_str(&spec.field);
        key.push(':');
        key.push_str(match spec.dir {
            SortDir::Asc => "asc",
            SortDir::Desc => "desc",
        });
        key.push(';');
    }
    key
}

fn materialize_text_stream_rows(
    index: &TextLineIndex,
    schema: &DatasetSchema,
    filter: Option<&QueryFilter>,
    sort: &[SortSpec],
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
) -> Result<(Vec<RowData>, u64), ServiceError> {
    let rows = collect_text_stream_rows(index, query_cancel, source_cancel)?;
    let (mut ordered, type_mismatch_count) = match filter {
        Some(filter) => filter_rows(
            &rows,
            &filter.schema,
            &filter.expr,
            filter.tz_offset_secs,
            query_cancel,
            source_cancel,
        )?,
        None => (rows, 0),
    };
    sort_rows(&mut ordered, &schema.fields, sort)?;
    Ok((ordered, type_mismatch_count))
}

fn page_from_materialized(
    rows: &[RowData],
    cursor: Option<&str>,
    limit: usize,
    type_mismatch_count: u64,
) -> Result<PageResult<RowData>, ServiceError> {
    let offset = match cursor {
        None => 0usize,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ServiceError::InvalidArgument("invalid pagination cursor".to_string()))?,
    };
    let total = rows.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let page_rows = rows[start..end].to_vec();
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

#[allow(clippy::too_many_arguments)]
fn fetch_text_stream_materialized(
    source_id: &SourceId,
    index: &TextLineIndex,
    schema: &DatasetSchema,
    filter: Option<&QueryFilter>,
    cursor: Option<&str>,
    limit: usize,
    sort: &[SortSpec],
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
    cache: &Mutex<TextStreamCache>,
) -> Result<PageResult<RowData>, ServiceError> {
    let key = TextStreamCacheKey {
        source_id: source_id.clone(),
        filter_key: text_stream_filter_key(filter),
        sort_key: text_stream_sort_key(sort),
    };
    let cached = {
        let guard = mutex_lock(cache, "text_stream_cache")?;
        guard.get(&key)
    };
    if let Some((rows, type_mismatch_count)) = cached {
        if text_stream_cancelled(query_cancel, source_cancel) {
            return Err(ServiceError::Cancelled(
                "text stream query cancelled".to_string(),
            ));
        }
        return page_from_materialized(&rows, cursor, limit, type_mismatch_count);
    }
    let (rows, type_mismatch_count) =
        materialize_text_stream_rows(index, schema, filter, sort, query_cancel, source_cancel)?;
    let rows = Arc::new(rows);
    {
        let mut guard = mutex_lock(cache, "text_stream_cache")?;
        guard.put(key, Arc::clone(&rows), type_mismatch_count);
    }
    if text_stream_cancelled(query_cancel, source_cancel) {
        return Err(ServiceError::Cancelled(
            "text stream query cancelled".to_string(),
        ));
    }
    page_from_materialized(&rows, cursor, limit, type_mismatch_count)
}

/// Parse an over-budget filtered `TextStream` pagination cursor.
///
/// Accepts both:
/// - the legacy plain integer `<match_offset>` (scan from line 0 and skip that
///   many matching rows), and
/// - the N-26 resume cursor `line:<next_0based_line>:<skip_matches>` (seek
///   directly to the given 0-based line via index checkpoints and skip
///   `skip_matches` matches from there).
fn parse_text_stream_filter_cursor(cursor: Option<&str>) -> Result<(u64, usize), ServiceError> {
    let invalid = || ServiceError::InvalidArgument("invalid pagination cursor".to_string());
    let Some(raw) = cursor else {
        return Ok((0, 0));
    };
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("line:") {
        let mut parts = rest.split(':');
        let line_raw = parts.next().ok_or_else(invalid)?;
        let skip_raw = parts.next().ok_or_else(invalid)?;
        if parts.next().is_some() {
            return Err(invalid());
        }
        let line = line_raw.parse::<u64>().map_err(|_| invalid())?;
        let skip = skip_raw.parse::<usize>().map_err(|_| invalid())?;
        return Ok((line, skip));
    }
    let offset = trimmed.parse::<usize>().map_err(|_| invalid())?;
    Ok((0, offset))
}

/// N-27: Parse a reverse resume cursor for over-budget filtered `line_no:desc`.
/// Accepts `rline:<exclusive_end_0based_line>:<skip_matches>` or legacy integer `<offset>`.
fn parse_text_stream_desc_filter_cursor(
    cursor: Option<&str>,
) -> Result<(Option<u64>, usize), ServiceError> {
    let invalid = || ServiceError::InvalidArgument("invalid pagination cursor".to_string());
    let Some(raw) = cursor else {
        return Ok((None, 0));
    };
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("rline:") {
        let mut parts = rest.split(':');
        let end_raw = parts.next().ok_or_else(invalid)?;
        let skip_raw = parts.next().ok_or_else(invalid)?;
        if parts.next().is_some() {
            return Err(invalid());
        }
        let end_line = end_raw.parse::<u64>().map_err(|_| invalid())?;
        let skip = skip_raw.parse::<usize>().map_err(|_| invalid())?;
        return Ok((Some(end_line), skip));
    }
    let offset = trimmed.parse::<usize>().map_err(|_| invalid())?;
    Ok((None, offset))
}

/// Fetch one page of a `TextStream` backend.
///
/// - Unfiltered default ascending (`line_no:asc` or no sort) uses direct sparse
///   checkpoint seek via `read_text_line_page` in O(stride + limit) time.
/// - Unfiltered `line_no:desc` also pages directly when the line count is complete.
/// - Sorted/filtered queries within the materialization budget scan/sort once
///   and reuse the bounded cache for subsequent pages.
/// - Over-budget filtered ascending/descending requests keep the bounded-memory
///   streaming paths; over-budget content sorts return `Unsupported`.
#[allow(clippy::too_many_arguments)]
fn fetch_text_stream(
    source_id: &SourceId,
    index: &TextLineIndex,
    schema: &DatasetSchema,
    filter: Option<&QueryFilter>,
    cursor: Option<&str>,
    limit: usize,
    sort: &[SortSpec],
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
    cache: &Mutex<TextStreamCache>,
) -> Result<PageResult<RowData>, ServiceError> {
    if limit == 0 {
        return Err(ServiceError::InvalidArgument(
            "limit must be greater than zero".to_string(),
        ));
    }
    if text_stream_cancelled(query_cancel, source_cancel) {
        return Err(ServiceError::Cancelled(
            "text stream query cancelled".to_string(),
        ));
    }
    let parse_plain_offset = |cursor: Option<&str>| -> Result<usize, ServiceError> {
        match cursor {
            None => Ok(0),
            Some(raw) => raw.parse::<usize>().map_err(|_| {
                ServiceError::InvalidArgument("invalid pagination cursor".to_string())
            }),
        }
    };
    let line_no_asc = sort.is_empty()
        || (sort.len() == 1 && sort[0].field == "line_no" && matches!(sort[0].dir, SortDir::Asc));
    let line_no_desc =
        sort.len() == 1 && sort[0].field == "line_no" && matches!(sort[0].dir, SortDir::Desc);
    let within_sort_budget = index.count_complete
        && index.file_size <= MAX_TEXT_SORT_BYTES
        && index.total_lines <= MAX_TEXT_SORT_ROWS as u64;

    match filter {
        None => {
            if line_no_asc {
                let offset = parse_plain_offset(cursor)?;
                let start = u64::try_from(offset).unwrap_or(u64::MAX);
                let (rows, has_more) = read_text_line_page(index, start, limit, query_cancel)?;
                if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
                    return Err(ServiceError::Cancelled(
                        "text stream query cancelled".to_string(),
                    ));
                }
                let next_cursor = has_more.then(|| offset.saturating_add(rows.len()).to_string());
                return Ok(PageResult {
                    rows,
                    next_cursor,
                    has_more,
                    total_estimate: index.count_complete.then_some(index.total_lines),
                    type_mismatch_count: 0,
                });
            }
            if line_no_desc && index.count_complete {
                let offset = parse_plain_offset(cursor)?;
                let total = index.total_lines;
                let offset_u64 = u64::try_from(offset).unwrap_or(u64::MAX);
                if offset_u64 >= total {
                    return Ok(PageResult {
                        rows: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                        total_estimate: Some(total),
                        type_mismatch_count: 0,
                    });
                }
                let remaining = total - offset_u64;
                let take = (limit as u64).min(remaining);
                let highest_idx = total - 1 - offset_u64;
                let lowest_idx = highest_idx + 1 - take;
                let (mut rows, _ignored_more) =
                    read_text_line_page(index, lowest_idx, take as usize, query_cancel)?;
                if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
                    return Err(ServiceError::Cancelled(
                        "text stream query cancelled".to_string(),
                    ));
                }
                rows.reverse();
                let consumed = rows.len();
                let has_more = consumed > 0 && lowest_idx > 0;
                let next_cursor = has_more.then(|| offset.saturating_add(consumed).to_string());
                return Ok(PageResult {
                    rows,
                    next_cursor,
                    has_more,
                    total_estimate: Some(total),
                    type_mismatch_count: 0,
                });
            }
            fetch_text_stream_materialized(
                source_id,
                index,
                schema,
                None,
                cursor,
                limit,
                sort,
                query_cancel,
                source_cancel,
                cache,
            )
        }
        Some(filter) => {
            let line_ordered = line_no_asc || line_no_desc;
            if line_ordered && within_sort_budget {
                return fetch_text_stream_materialized(
                    source_id,
                    index,
                    schema,
                    Some(filter),
                    cursor,
                    limit,
                    sort,
                    query_cancel,
                    source_cancel,
                    cache,
                );
            }
            if !line_ordered {
                return fetch_text_stream_materialized(
                    source_id,
                    index,
                    schema,
                    Some(filter),
                    cursor,
                    limit,
                    sort,
                    query_cancel,
                    source_cancel,
                    cache,
                );
            }
            if line_no_asc {
                // N-26: resume at the recorded 0-based line via sparse index
                // checkpoints in bounded batches so each page scans only its
                // own forward section instead of O(pages x N) from byte 0.
                let (resume_line, skip_matches) = parse_text_stream_filter_cursor(cursor)?;
                let mut cursor_line = resume_line;
                let mut skipped_matches = 0usize;
                let mut collected = Vec::with_capacity(limit.min(1024).saturating_add(1));
                let mut has_more = false;
                let mut next_cursor: Option<String> = None;
                let mut type_mismatch_count = 0u64;
                'scan: loop {
                    if text_stream_cancelled(query_cancel, source_cancel) {
                        return Err(ServiceError::Cancelled(
                            "text stream query cancelled".to_string(),
                        ));
                    }
                    if index.count_complete && cursor_line >= index.total_lines {
                        break;
                    }
                    let (batch, batch_has_more) = read_text_line_page(
                        index,
                        cursor_line,
                        TEXT_STREAM_FILTER_RESUME_BATCH,
                        query_cancel,
                    )?;
                    if batch.is_empty() {
                        break;
                    }
                    let batch_len = batch.len() as u64;
                    for (idx, row) in batch.into_iter().enumerate() {
                        if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
                            return Err(ServiceError::Cancelled(
                                "text stream query cancelled".to_string(),
                            ));
                        }
                        let outcome =
                            eval_row(&filter.expr, &row, &filter.schema, filter.tz_offset_secs);
                        type_mismatch_count =
                            type_mismatch_count.saturating_add(outcome.type_mismatches);
                        if outcome.matched {
                            if skipped_matches < skip_matches {
                                skipped_matches = skipped_matches.saturating_add(1);
                            } else if collected.len() < limit {
                                collected.push(row);
                            } else {
                                has_more = true;
                                let next_line = cursor_line.saturating_add(idx as u64);
                                next_cursor = Some(format!("line:{next_line}:0"));
                                break 'scan;
                            }
                        }
                    }
                    if !batch_has_more || batch_len == 0 {
                        break;
                    }
                    cursor_line = cursor_line.saturating_add(batch_len);
                }
                Ok(PageResult {
                    rows: collected,
                    next_cursor,
                    has_more,
                    total_estimate: None,
                    type_mismatch_count,
                })
            } else if index.count_complete {
                // N-27: reverse checkpoint-based paging for over-budget filtered `line_no:desc`.
                // Walks backwards in bounded batches using sparse line index checkpoints so
                // subsequent pages resume from the previous stop line instead of rescanning from 0.
                let (end_opt, skip_matches) = parse_text_stream_desc_filter_cursor(cursor)?;
                let mut end_line = end_opt.unwrap_or(index.total_lines).min(index.total_lines);
                let mut skipped_matches = 0usize;
                let mut collected = Vec::with_capacity(limit.min(1024).saturating_add(1));
                let mut has_more = false;
                let mut next_cursor: Option<String> = None;
                let mut type_mismatch_count = 0u64;
                'rscan: while end_line > 0 {
                    if text_stream_cancelled(query_cancel, source_cancel) {
                        return Err(ServiceError::Cancelled(
                            "text stream query cancelled".to_string(),
                        ));
                    }
                    let batch_start =
                        end_line.saturating_sub(TEXT_STREAM_FILTER_RESUME_BATCH as u64);
                    let batch_len = (end_line - batch_start) as usize;
                    let (batch, _) =
                        read_text_line_page(index, batch_start, batch_len, query_cancel)?;
                    if batch.is_empty() {
                        break;
                    }
                    for (idx, row) in batch.into_iter().enumerate().rev() {
                        if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
                            return Err(ServiceError::Cancelled(
                                "text stream query cancelled".to_string(),
                            ));
                        }
                        let outcome =
                            eval_row(&filter.expr, &row, &filter.schema, filter.tz_offset_secs);
                        type_mismatch_count =
                            type_mismatch_count.saturating_add(outcome.type_mismatches);
                        if outcome.matched {
                            if skipped_matches < skip_matches {
                                skipped_matches = skipped_matches.saturating_add(1);
                            } else if collected.len() < limit {
                                collected.push(row);
                            } else {
                                has_more = true;
                                let next_end_exclusive = batch_start.saturating_add(idx as u64 + 1);
                                next_cursor = Some(format!("rline:{next_end_exclusive}:0"));
                                break 'rscan;
                            }
                        }
                    }
                    end_line = batch_start;
                }
                Ok(PageResult {
                    rows: collected,
                    next_cursor,
                    has_more,
                    total_estimate: None,
                    type_mismatch_count,
                })
            } else {
                let offset = parse_plain_offset(cursor)?;
                let keep = offset.saturating_add(limit).saturating_add(1);
                let mut total_matches = 0usize;
                let mut tail: VecDeque<RowData> = VecDeque::new();
                let mut type_mismatch_count = 0u64;
                scan_text_lines_streaming(index, query_cancel, |_line_no, row| {
                    if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
                        return Err(ServiceError::Cancelled(
                            "text stream query cancelled".to_string(),
                        ));
                    }
                    let outcome =
                        eval_row(&filter.expr, &row, &filter.schema, filter.tz_offset_secs);
                    type_mismatch_count =
                        type_mismatch_count.saturating_add(outcome.type_mismatches);
                    if outcome.matched {
                        total_matches = total_matches.saturating_add(1);
                        tail.push_back(row);
                        while tail.len() > keep {
                            tail.pop_front();
                        }
                    }
                    Ok(true)
                })?;
                let mut desc_rows: Vec<RowData> = tail.into_iter().rev().collect();
                let start = offset.min(desc_rows.len());
                let end = offset.saturating_add(limit).min(desc_rows.len());
                let page_rows: Vec<RowData> = desc_rows.drain(start..end).collect();
                let has_more = total_matches > offset.saturating_add(page_rows.len());
                let next_cursor =
                    has_more.then(|| offset.saturating_add(page_rows.len()).to_string());
                Ok(PageResult {
                    rows: page_rows,
                    next_cursor,
                    has_more,
                    total_estimate: Some(total_matches as u64),
                    type_mismatch_count,
                })
            }
        }
    }
}

fn count_text_stream(
    index: &TextLineIndex,
    filter: Option<&QueryFilter>,
    query_cancel: Option<&AtomicBool>,
    source_cancel: Option<&AtomicBool>,
) -> Result<CountResult, ServiceError> {
    if text_stream_cancelled(query_cancel, source_cancel) {
        return Err(ServiceError::Cancelled(
            "text stream count cancelled".to_string(),
        ));
    }
    if filter.is_none() && index.count_complete {
        let count = index.total_lines;
        return Ok(CountResult {
            exact: Some(count),
            estimate: count,
            is_exact: true,
        });
    }
    let mut matched = 0u64;
    scan_text_lines_streaming(index, query_cancel, |_line_no, row| {
        if source_cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
            return Err(ServiceError::Cancelled(
                "text stream count cancelled".to_string(),
            ));
        }
        match filter {
            Some(filter) => {
                if eval_row(&filter.expr, &row, &filter.schema, filter.tz_offset_secs).matched {
                    matched = matched.saturating_add(1);
                }
            }
            None => matched = matched.saturating_add(1),
        }
        Ok(true)
    })?;
    Ok(CountResult {
        exact: Some(matched),
        estimate: matched,
        is_exact: true,
    })
}

fn fetch_in_memory_rows(
    rows: &[RowData],
    fields: &[FieldSchema],
    cursor: Option<&str>,
    limit: usize,
    sort: &[futileviewer_service::SortSpec],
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
    sort: &[futileviewer_service::SortSpec],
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
            return Err(ServiceError::Cancelled(
                "in-memory filter cancelled".to_string(),
            ));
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
    sort: &[futileviewer_service::SortSpec],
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
    sort: &[futileviewer_service::SortSpec],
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
        let descending = matches!(spec.dir, futileviewer_service::SortDir::Desc);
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
        if !plugins_dir
            .join("wechat-ios")
            .join("manifest.json")
            .is_file()
        {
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
        msg_conn
            .execute(&create_sql, [])
            .expect("create chat table");
        let insert_sql = format!(
            "INSERT INTO \"Chat_{alice_md5}\" (CreateTime, Des, Message, Type) VALUES (?1, ?2, ?3, ?4)"
        );
        msg_conn
            .execute(
                &insert_sql,
                rusqlite::params![1700000100_i64, 0, "base_msg", 1],
            )
            .expect("insert base msg");
        msg_conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint base");
        msg_conn
            .execute(
                &insert_sql,
                rusqlite::params![1700000200_i64, 1, "wal_only_secret_msg", 1],
            )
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
            conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)", [])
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
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source");

        let located = service
            .locate_row(&info.id, "table:notes", 85)
            .expect("locate row 85");
        assert_eq!(located.rowid, Some(85));
        assert_eq!(located.table.as_deref(), Some("notes"));
        assert!(
            located.page >= 2,
            "expected leaf page >= 2, got {}",
            located.page
        );

        // Verify the located offset actually points to the cell containing ROW_MARKER_0085.
        let slice = service
            .raw_read(
                &futileviewer_service::RawTarget::SourceMain(info.id.clone()),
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
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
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
            futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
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
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");
        let _ = service.wait_hash(&info.id).expect("wait hash");
        let qid = service
            .query(futileviewer_service::QueryRequest {
                source_id: info.id.clone(),
                dataset_id: futileviewer_service::DatasetId::new("items"),
                filter: None,
                sort: Vec::new(),
                page_size: None,
                tz_offset_secs: None,
            })
            .expect("query");

        let opts_orig = futileviewer_service::ExportOptions {
            output_path: Some(db_path.to_string_lossy().into_owned()),
            include_metadata_header: false,
            include_decoded_timestamps: false,
            timezone: "UTC+08:00".to_string(),
            blob_mode: futileviewer_service::BlobExportMode::Skip,
            limit: None,
        };
        let err1 = service.export(&qid, futileviewer_service::ExportFormat::Csv, opts_orig);
        assert!(err1.is_err(), "exporting onto original DB must be rejected");

        let wal_target = work.path().join("guard.sqlite-wal");
        let opts_wal = futileviewer_service::ExportOptions {
            output_path: Some(wal_target.to_string_lossy().into_owned()),
            include_metadata_header: false,
            include_decoded_timestamps: false,
            timezone: "UTC+08:00".to_string(),
            blob_mode: futileviewer_service::BlobExportMode::Skip,
            limit: None,
        };
        let err2 = service.export(
            &qid,
            futileviewer_service::ExportFormat::JsonLines,
            opts_wal,
        );
        assert!(
            err2.is_err(),
            "exporting onto -wal companion must be rejected"
        );

        // R-07: Hardlink pointing to original DB must also be rejected.
        let hardlink_path = work.path().join("guard_hardlink.sqlite");
        if std::fs::hard_link(&db_path, &hardlink_path).is_ok() {
            let opts_hl = futileviewer_service::ExportOptions {
                output_path: Some(hardlink_path.to_string_lossy().into_owned()),
                include_metadata_header: false,
                include_decoded_timestamps: false,
                timezone: "UTC+08:00".to_string(),
                blob_mode: futileviewer_service::BlobExportMode::Skip,
                limit: None,
            };
            let err3 = service.export(&qid, futileviewer_service::ExportFormat::Csv, opts_hl);
            assert!(
                err3.is_err(),
                "exporting onto hardlink of original DB must be rejected"
            );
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
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");

        let sid = service
            .start_byte_search(
                &futileviewer_service::RawTarget::SourceMain(info.id.clone()),
                futileviewer_service::ByteSearchMode::Text {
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
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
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
                &futileviewer_service::RawTarget::SourceMain(info.id.clone()),
                futileviewer_service::ByteSearchMode::Text {
                    pattern: "NOT_PRESENT_XYZ".to_string(),
                    encodings: vec!["utf-8".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .expect("start_byte_search");

        let report = service
            .close_with_report(&info.id)
            .expect("close_with_report");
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
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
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
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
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
            futileviewer_service::ExportFormat::JsonLines,
            futileviewer_service::ExportOptions {
                output_path: Some(out_over.to_string_lossy().into_owned()),
                include_metadata_header: true,
                include_decoded_timestamps: false,
                timezone: "UTC+08:00".to_string(),
                blob_mode: futileviewer_service::BlobExportMode::Skip,
                limit: Some((MAX_EXPORT_ROWS + 1) as u64),
            },
        );
        assert!(matches!(err, Err(ServiceError::InvalidArgument(_))));

        // Valid limit=2 writes exact _meta.row_count=2 without pre-scan COUNT.
        let out_ok = work.path().join("ok.jsonl");
        let res = service
            .export(
                &qid,
                futileviewer_service::ExportFormat::JsonLines,
                futileviewer_service::ExportOptions {
                    output_path: Some(out_ok.to_string_lossy().into_owned()),
                    include_metadata_header: true,
                    include_decoded_timestamps: false,
                    timezone: "UTC+08:00".to_string(),
                    blob_mode: futileviewer_service::BlobExportMode::Skip,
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
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);",
            )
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
                Duration::from_millis(3000),
            )
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("timed out during host callback 'host.sqlite.query'"),
            "expected timeout specifically during host.sqlite.query, got: {msg}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(8),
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
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);",
            )
            .expect("seed");
        }

        let service =
            Arc::new(CoreService::new(Some(sidecar.path().to_path_buf())).expect("service"));
        let info = service
            .open(
                &db_path.to_string_lossy(),
                futileviewer_service::OpenMode::WorkingCopy { copy_dir: None },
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
            matches!(
                sql_res,
                Err(ServiceError::Cancelled(_)) | Err(ServiceError::NotFound(_))
            ),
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
        assert!(
            listed.contains(&sqlite_info.id),
            "busy sqlite source must remain listed"
        );
        assert!(
            listed.contains(&json_info.id),
            "busy json source must remain listed"
        );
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
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);",
            )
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
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);",
            )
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
            assert_eq!(
                pending.len(),
                1,
                "busy ephemeral source must be queued once"
            );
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
    fn glm10_query_and_sql_reject_limit_above_50000() {
        let service = CoreService::new(None).expect("service");
        for limit in [50_001u32, u32::MAX] {
            let query_err = service
                .query(QueryRequest {
                    source_id: SourceId::new("glm10-source"),
                    dataset_id: DatasetId::new("glm10-dataset"),
                    filter: None,
                    sort: Vec::new(),
                    page_size: Some(limit),
                    tz_offset_secs: None,
                })
                .expect_err("query page_size above 50000 must be rejected");
            assert!(
                matches!(query_err, ServiceError::InvalidArgument(_)),
                "expected InvalidArgument for query page_size {limit}, got: {query_err:?}"
            );

            let fetch_err = service
                .fetch(&QueryId::new("glm10-query"), None, limit)
                .expect_err("fetch limit above 50000 must be rejected");
            assert!(
                matches!(fetch_err, ServiceError::InvalidArgument(_)),
                "expected InvalidArgument for fetch limit {limit}, got: {fetch_err:?}"
            );

            let sql_err = service
                .execute_sql(&SourceId::new("glm10-source"), "SELECT 1", limit)
                .expect_err("execute_sql limit above 50000 must be rejected");
            assert!(
                matches!(sql_err, ServiceError::InvalidArgument(_)),
                "expected InvalidArgument for execute_sql limit {limit}, got: {sql_err:?}"
            );
        }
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

        // Ensure the background original-evidence hash worker has finished before
        // replacing the session log, so it cannot recreate `sessions.jsonl`
        // between remove_file and create_dir and make this test flaky.
        service
            .wait_hash(&info.id)
            .expect("wait for background hash before replacing session log");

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
            assert!(
                wal_copy.is_file(),
                "working copy must include -wal companion"
            );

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
            assert_eq!(
                remaining, 0,
                "deferred cleanup must remove partial copy dir"
            );
            assert!(
                !copy_dir.exists(),
                "partial working copy dir must be deleted"
            );
        }
    }

    #[test]
    fn u01_open_with_options_can_open_wal_directly_without_auto_linking() {
        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("u01_direct.db");
        let wal_path = work.path().join("u01_direct.db-wal");
        let conn = rusqlite::Connection::open(&db_path).expect("create db");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO items (id, body) VALUES (1, 'WAL_DIRECT_MARKER');",
        )
        .expect("seed wal db");
        assert!(wal_path.is_file(), "WAL companion must exist");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let direct = service
            .open_with_options(
                &wal_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
                false,
            )
            .expect("open WAL directly");
        assert_eq!(
            PathBuf::from(&direct.path),
            wal_path,
            "auto_link_companions=false must keep the requested -wal path"
        );
        assert!(
            direct.name.ends_with("-wal"),
            "source name should reflect the -wal file, got {}",
            direct.name
        );
        service
            .close_with_report(&direct.id)
            .expect("close direct WAL source");

        let linked = service
            .open_with_options(
                &wal_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
                true,
            )
            .expect("open with auto-link");
        assert_eq!(
            PathBuf::from(&linked.path),
            db_path,
            "auto_link_companions=true must redirect -wal to the sibling main database"
        );
        assert_eq!(linked.format, "sqlite");
        service
            .close_with_report(&linked.id)
            .expect("close linked source");
        drop(conn);
    }

    #[test]
    fn g04_wal_byte_search_hits_include_frame_page_and_table() {
        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("g04_wal_hits.db");
        let conn = rusqlite::Connection::open(&db_path).expect("create db");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE assets (id INTEGER PRIMARY KEY, filename TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO assets (id, filename) VALUES (1, 'WAL_HIT_MARKER_XYZ');",
        )
        .expect("seed wal db");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source");
        let search_id = service
            .start_byte_search(
                &RawTarget::SourceWal(info.id.clone()),
                ByteSearchMode::Text {
                    pattern: "WAL_HIT_MARKER_XYZ".to_string(),
                    encodings: vec!["utf-8".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .expect("start WAL byte search");
        let mut status = None;
        for _ in 0..200 {
            let current = service.search_status(&search_id).expect("status");
            if current.state != "running" {
                status = Some(current);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = status.expect("search should finish");
        assert_eq!(status.state, "completed");
        assert!(
            status.hit_count >= 1,
            "expected WAL marker hit, got {status:?}"
        );
        let hits = service.search_hits(&search_id, 0, 10).expect("hits");
        assert!(
            hits.rows.iter().any(|hit| {
                hit.wal_frame.is_some()
                    && hit.page_number.is_some()
                    && hit.table_name.as_deref() == Some("assets")
            }),
            "expected WAL hit metadata (wal_frame/page_number/table_name), got {:?}",
            hits.rows
        );
        service.close_with_report(&info.id).expect("close source");
        drop(conn);
    }

    #[test]
    fn g01_core_recover_deleted_report_filtered_returns_records() {
        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("g01_core_rec.db");
        let conn = rusqlite::Connection::open(&db_path).expect("create db");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE assets (id INTEGER PRIMARY KEY, filename TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO assets (id, filename) VALUES (1, 'CORE_OLD_NAME');
             UPDATE assets SET filename = 'CORE_LIVE_NAME' WHERE id = 1;",
        )
        .expect("seed wal db");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source");
        let report = service
            .recover_deleted_report_filtered(&info.id, 64, 1, Some("core_old_name"))
            .expect("filtered recover");
        let record = report
            .records
            .iter()
            .find(|record| {
                record
                    .fields
                    .iter()
                    .any(|field| field.name == "filename" && field.value == "CORE_OLD_NAME")
            })
            .unwrap_or_else(|| panic!("expected recovered record, got {:?}", report.records));
        assert_eq!(record.table_name.as_deref(), Some("assets"));
        assert_eq!(record.rowid, 1);
        assert!(
            report.fragments.iter().all(|fragment| fragment
                .text_preview
                .to_lowercase()
                .contains("core_old_name")
                || fragment
                    .table_name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case("assets"))),
            "filtered fragments must match query or table name: {:?}",
            report.fragments
        );
        service.close_with_report(&info.id).expect("close source");
        drop(conn);
    }

    #[test]
    fn a21_zero_copy_immutable_companion_autolink_is_rejected_not_downgraded() {
        use rusqlite::Connection;

        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("a21_evidence.db");
        let wal_path = work.path().join("a21_evidence.db-wal");
        let conn = Connection::open(&db_path).expect("create db");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO items (id, body) VALUES (1, 'A21_WAL_ROW');",
        )
        .expect("seed wal db");
        assert!(wal_path.is_file(), "WAL companion must exist");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let err = service
            .open_with_options(
                &wal_path.to_string_lossy(),
                OpenMode::ZeroCopyImmutable,
                true,
            )
            .expect_err("ZeroCopyImmutable + auto-link must fail instead of downgrading");
        assert!(
            matches!(err, ServiceError::Unsupported(_)),
            "expected explicit Unsupported error, got: {err:?}"
        );
        let message = err.to_string();
        assert!(
            message.contains("WorkingCopy") && message.contains("auto_link_companions"),
            "error must instruct caller to switch to WorkingCopy or disable auto-link: {message}"
        );
        assert!(
            service.list_sources().expect("list sources").is_empty(),
            "rejected companion open must not leave a downgraded WorkingCopy source registered"
        );
        drop(conn);
    }

    #[test]
    fn a20_zero_copy_recovery_preserves_wal_shm_and_original_directory() {
        use rusqlite::Connection;
        use sha2::{Digest, Sha256};
        use std::time::SystemTime;

        fn sha256_file(path: &Path) -> String {
            let mut file = File::open(path).expect("open for hash");
            let mut hasher = Sha256::new();
            let mut buffer = [0u8; 8192];
            loop {
                let read = file.read(&mut buffer).expect("read for hash");
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            hasher
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        }

        fn stamp(path: &Path) -> (String, SystemTime) {
            let mtime = std::fs::metadata(path)
                .expect("stat evidence file")
                .modified()
                .expect("mtime");
            (sha256_file(path), mtime)
        }

        fn dir_entries(dir: &Path) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .expect("read dir")
                .map(|entry| {
                    entry
                        .expect("dir entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        }

        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_path = work.path().join("evidence.db");
        let wal_path = work.path().join("evidence.db-wal");
        let shm_path = work.path().join("evidence.db-shm");
        let conn = Connection::open(&db_path).expect("create evidence db");
        conn.execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             PRAGMA secure_delete = OFF;
             CREATE TABLE assets (id INTEGER PRIMARY KEY, filename TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO assets (id, filename) VALUES (1, 'A20_OLD_WAL_NAME');
             UPDATE assets SET filename = 'A20_LIVE_WAL_NAME' WHERE id = 1;",
        )
        .expect("seed WAL evidence");
        assert!(db_path.is_file(), "evidence.db must exist");
        assert!(wal_path.is_file(), "evidence.db-wal must exist");
        assert!(shm_path.is_file(), "evidence.db-shm must exist");

        let db_before = stamp(&db_path);
        let wal_before = stamp(&wal_path);
        let shm_before = stamp(&shm_path);
        let entries_before = dir_entries(work.path());

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(&db_path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
            .expect("open zero-copy immutable");
        let report = service
            .recover_deleted_report_filtered(&info.id, 64, 10, Some("a20_old_wal_name"))
            .expect("recover deleted report filtered");
        assert!(report.pages_scanned >= 1);
        service
            .close_with_report(&info.id)
            .expect("close zero-copy source");

        assert_eq!(stamp(&db_path), db_before, "evidence.db must be unchanged");
        assert_eq!(
            stamp(&wal_path),
            wal_before,
            "evidence.db-wal must be unchanged"
        );
        assert_eq!(
            stamp(&shm_path),
            shm_before,
            "evidence.db-shm must be unchanged"
        );
        assert_eq!(
            dir_entries(work.path()),
            entries_before,
            "zero-copy recovery must not create extra files (e.g. -shm/-wal) or remove entries"
        );
        drop(conn);
    }

    #[test]
    fn extract_strings_handles_ascii_utf8_and_utf16le() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let path = work.path().join("mixed_strings.bin");
        let utf8_text = "中文提取测试";
        let utf16_text = "ping 192.168.68.57";

        let mut data = Vec::new();
        data.extend_from_slice(b"\x00\x01HELLO_ASCII\x00\xff\x00");
        data.extend_from_slice(utf8_text.as_bytes());
        data.extend_from_slice(&[0u8, 0]);
        if !data.len().is_multiple_of(2) {
            data.push(0);
        }
        let utf16_offset = data.len() as u64;
        let utf16_bytes: Vec<u8> = utf16_text
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        data.extend_from_slice(&utf16_bytes);
        data.extend_from_slice(&[0u8, 0, 0xff, 0xff]);
        std::fs::write(&path, &data).expect("write synthetic strings");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source");
        let target = RawTarget::SourceMain(info.id.clone());
        let scan_len = (data.len() as u32).max(1);

        let ascii = service
            .extract_strings(&target, "ascii", 4, 100, 0, scan_len)
            .expect("extract ascii");
        let ascii_hit = ascii
            .iter()
            .find(|item| item.text == "HELLO_ASCII")
            .expect("ascii hit");
        assert_eq!(ascii_hit.encoding, "ascii");
        assert_eq!(ascii_hit.offset, 2);
        assert_eq!(ascii_hit.len, "HELLO_ASCII".len());
        let start = ascii_hit.offset as usize;
        assert_eq!(
            &data[start..start + ascii_hit.len],
            b"HELLO_ASCII",
            "ascii offset/len must slice exact raw bytes"
        );

        let utf8 = service
            .extract_strings(&target, "utf-8", 4, 100, 0, scan_len)
            .expect("extract utf-8");
        let utf8_hit = utf8
            .iter()
            .find(|item| item.text == utf8_text)
            .expect("utf-8 CJK hit");
        assert_eq!(utf8_hit.encoding, "utf-8");
        assert_eq!(utf8_hit.len, utf8_text.len());
        let start = utf8_hit.offset as usize;
        assert_eq!(&data[start..start + utf8_hit.len], utf8_text.as_bytes());

        let utf16 = service
            .extract_strings(&target, "utf-16le", 4, 100, 0, scan_len)
            .expect("extract utf-16le");
        let utf16_hit = utf16
            .iter()
            .find(|item| item.text == utf16_text)
            .expect("utf-16le ping hit");
        assert_eq!(utf16_hit.encoding, "utf-16le");
        assert_eq!(utf16_hit.offset, utf16_offset);
        assert_eq!(utf16_hit.len, utf16_bytes.len());
        let start = utf16_hit.offset as usize;
        assert_eq!(&data[start..start + utf16_hit.len], utf16_bytes.as_slice());

        assert!(matches!(
            service.extract_strings(&target, "latin-1", 4, 100, 0, scan_len),
            Err(ServiceError::InvalidArgument(_))
        ));
        let _ = service.close(&info.id);
    }

    #[test]
    fn a09_extract_strings_truncated_flag_unicode_and_utf16be() {
        let work = tempfile::tempdir().expect("tempdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let path = work.path().join("strings_unicode.bin");
        let long_ascii = "Z".repeat(350);
        let utf16be_text = "こんにちはカタカナКириллица😀";
        let utf16be_bytes: Vec<u8> = utf16be_text
            .encode_utf16()
            .flat_map(|unit| unit.to_be_bytes())
            .collect();
        let mut data = Vec::new();
        data.extend_from_slice(long_ascii.as_bytes());
        data.push(0u8);
        data.extend_from_slice(b"AFTER_SEP");
        data.push(0u8);
        if !data.len().is_multiple_of(2) {
            data.push(0u8);
        }
        data.extend_from_slice(&[0xFFu8, 0xFFu8]);
        let utf16be_offset = data.len() as u64;
        data.extend_from_slice(&utf16be_bytes);
        data.extend_from_slice(&[0u8, 0u8, 0xFFu8, 0xFFu8]);
        std::fs::write(&path, &data).expect("write synthetic strings");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source");
        let target = RawTarget::SourceMain(info.id.clone());
        let scan_len = (data.len() as u32).max(1);

        let ascii = service
            .extract_strings(&target, "ascii", 4, 100, 0, scan_len)
            .expect("extract ascii");
        let long_hit = ascii
            .iter()
            .find(|item| item.offset == 0)
            .expect("long ascii hit");
        assert!(
            long_hit.truncated,
            "run exceeding 300 chars must set truncated"
        );
        assert_eq!(long_hit.text.chars().count(), MAX_EXTRACT_TEXT_CHARS);
        assert_eq!(long_hit.len, 350);
        let short_hit = ascii
            .iter()
            .find(|item| item.text == "AFTER_SEP")
            .expect("short ascii hit");
        assert!(!short_hit.truncated);

        let utf16be = service
            .extract_strings(&target, "utf-16be", 4, 100, 0, scan_len)
            .expect("extract utf-16be");
        let be_hit = utf16be
            .iter()
            .find(|item| item.text == utf16be_text)
            .expect("utf-16be unicode hit");
        assert_eq!(be_hit.encoding, "utf-16be");
        assert_eq!(be_hit.offset, utf16be_offset);
        assert_eq!(be_hit.len, utf16be_bytes.len());
        assert!(!be_hit.truncated);
        let _ = service.close(&info.id);
    }

    #[test]
    fn a15_blob_ref_ids_are_scoped_by_source_id() {
        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_a = work.path().join("a.sqlite");
        let db_b = work.path().join("b.sqlite");
        let payload_a = b"SOURCE_A_BLOB_BYTES";
        let payload_b = b"SOURCE_B_OTHER_DATA";
        for (path, payload) in [(&db_a, &payload_a[..]), (&db_b, &payload_b[..])] {
            let conn = rusqlite::Connection::open(path).expect("create db");
            conn.execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY, data BLOB);")
                .expect("create table");
            conn.execute(
                "INSERT INTO items (id, data) VALUES (1, ?1)",
                rusqlite::params![payload],
            )
            .expect("insert blob");
        }

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info_a = service
            .open(
                &db_a.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open a");
        let info_b = service
            .open(
                &db_b.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open b");

        let fetch_blob_id = |service: &CoreService, source_id: &SourceId| -> BlobRefId {
            let query_id = service
                .query(QueryRequest {
                    source_id: source_id.clone(),
                    dataset_id: DatasetId::new("items"),
                    filter: None,
                    sort: Vec::new(),
                    page_size: Some(10),
                    tz_offset_secs: None,
                })
                .expect("query");
            let page = service.fetch(&query_id, None, 10).expect("fetch");
            match &page.rows[0].values[1] {
                CellValue::BlobRef { id, .. } => id.clone(),
                other => panic!("expected BlobRef, got {other:?}"),
            }
        };

        let id_a = fetch_blob_id(&service, &info_a.id);
        let id_b = fetch_blob_id(&service, &info_b.id);
        assert_ne!(id_a, id_b, "blob ids must differ across sources");
        assert!(
            id_a.as_str().starts_with(&format!("{}::", info_a.id)),
            "blob id must be source scoped: {id_a}"
        );
        assert!(
            id_b.as_str().starts_with(&format!("{}::", info_b.id)),
            "blob id must be source scoped: {id_b}"
        );
        assert_eq!(
            service
                .raw_read(&RawTarget::Blob(id_a), 0, 64)
                .expect("read a blob"),
            payload_a
        );
        assert_eq!(
            service
                .raw_read(&RawTarget::Blob(id_b), 0, 64)
                .expect("read b blob"),
            payload_b
        );
        let _ = service.close(&info_a.id);
        let _ = service.close(&info_b.id);
    }

    #[test]
    fn a25_single_segment_relative_path_uses_current_dir() {
        assert_eq!(
            sibling_parent_dir(Path::new("single_segment.db")),
            Path::new(".")
        );
        assert_eq!(sibling_parent_dir(Path::new("")), Path::new("."));
        let found = collect_sibling_dbs(Path::new("single_segment.db"));
        assert!(found.iter().all(|path| !path.is_empty()));
    }

    #[test]
    fn k01_export_guarded_text_blocks_evidence_companion_and_hardlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("orig.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("create sqlite db");
            conn.execute_batch("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO items(body) VALUES ('keep-me');")
                .expect("seed sqlite");
        }
        let wal_path = dir.path().join("orig.sqlite-wal");
        std::fs::write(&wal_path, b"wal-bytes").expect("write wal");

        let sha_before = futileviewer_export::compute_file_sha256(&db_path).expect("sha before");
        let mtime_before = std::fs::metadata(&db_path).unwrap().modified().unwrap();

        let service = CoreService::new(Some(dir.path().join("work"))).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open");

        // Must refuse overwriting original evidence and companion WAL.
        assert!(matches!(
            service.export_guarded_text(&db_path, b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));
        assert!(matches!(
            service.export_guarded_text(&wal_path, b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));

        // Must refuse overwriting a hardlink pointing at original evidence.
        let hl = dir.path().join("hardlink.csv");
        if std::fs::hard_link(&db_path, &hl).is_ok() {
            assert!(matches!(
                service.export_guarded_text(&hl, b"evil", "timeline_csv"),
                Err(ServiceError::PermissionDenied(_))
            ));
        }

        // Valid export path succeeds and returns SHA-256 of written content.
        let out_csv = dir.path().join("timeline.csv");
        let payload = b"timestamp,summary\r\n2026-01-01,ok\r\n";
        let digest = service
            .export_guarded_text(&out_csv, payload, "timeline_csv")
            .expect("guarded export succeeds");
        assert_eq!(digest.len(), 64);
        assert_eq!(std::fs::read(&out_csv).unwrap(), payload);

        // Original evidence must remain untouched.
        assert_eq!(
            futileviewer_export::compute_file_sha256(&db_path).expect("sha after"),
            sha_before
        );
        assert_eq!(
            std::fs::metadata(&db_path).unwrap().modified().unwrap(),
            mtime_before
        );
        let _ = service.close_fast_on_exit(&info.id);
    }

    #[test]
    fn k05_list_descriptor_messages_rejects_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let big_path = dir.path().join("huge.binpb");
        let file = std::fs::File::create(&big_path).expect("create");
        file.set_len(16 * 1024 * 1024 + 64).expect("set_len");
        let service = CoreService::new(Some(dir.path().join("work"))).expect("service");
        let err = service
            .list_protobuf_descriptor_messages(&big_path)
            .expect_err("oversized descriptor must fail");
        assert!(matches!(err, ServiceError::InvalidArgument(_)));
    }

    fn seed_items_sqlite(path: &Path, body: &str) {
        let conn = rusqlite::Connection::open(path).expect("open seed sqlite");
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT);
             INSERT INTO items (id, body) VALUES (1, 'seed');",
        )
        .expect("seed sqlite");
        conn.execute(
            "INSERT INTO items (id, body) VALUES (2, ?1)",
            rusqlite::params![body],
        )
        .expect("insert seed row");
    }

    #[test]
    fn ds01_export_rejects_overwriting_second_open_source_and_wal() {
        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let db_a = work.path().join("ds01_a.sqlite");
        let db_b = work.path().join("ds01_b.sqlite");
        seed_items_sqlite(&db_a, "source-a");
        seed_items_sqlite(&db_b, "source-b");
        let db_b_wal = work.path().join("ds01_b.sqlite-wal");

        let wal_writer = rusqlite::Connection::open(&db_b).expect("open wal writer");
        wal_writer
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
            .expect("enable wal");
        wal_writer
            .execute("INSERT INTO items (id, body) VALUES (3, 'wal-only')", [])
            .expect("write wal row");
        assert!(db_b_wal.is_file(), "expected non-empty WAL companion");

        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info_a = service
            .open(
                &db_a.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source a");
        let info_b = service
            .open(
                &db_b.to_string_lossy(),
                OpenMode::WorkingCopy { copy_dir: None },
            )
            .expect("open source b");
        service.wait_hash(&info_a.id).expect("wait hash a");
        service.wait_hash(&info_b.id).expect("wait hash b");

        let query_id = service
            .query(QueryRequest {
                source_id: info_a.id.clone(),
                dataset_id: DatasetId::new("items"),
                filter: None,
                sort: Vec::new(),
                page_size: Some(10),
                tz_offset_secs: None,
            })
            .expect("query source a");

        let make_opts = |path: &Path| ExportOptions {
            output_path: Some(path.to_string_lossy().into_owned()),
            include_metadata_header: false,
            include_decoded_timestamps: false,
            timezone: "UTC+8".to_string(),
            blob_mode: futileviewer_service::BlobExportMode::Skip,
            limit: None,
        };

        let err_main = service.export(&query_id, ExportFormat::JsonLines, make_opts(&db_b));
        assert!(
            matches!(err_main, Err(ServiceError::PermissionDenied(_))),
            "export from source a onto source b main must be rejected: {err_main:?}"
        );

        let err_wal = service.export(&query_id, ExportFormat::Csv, make_opts(&db_b_wal));
        assert!(
            matches!(err_wal, Err(ServiceError::PermissionDenied(_))),
            "export from source a onto source b -wal must be rejected: {err_wal:?}"
        );

        let err_guarded = service.export_guarded_text(&db_b_wal, b"evil", "timeline_csv");
        assert!(
            matches!(err_guarded, Err(ServiceError::PermissionDenied(_))),
            "guarded export onto source b -wal must be rejected: {err_guarded:?}"
        );

        let _ = service.close_with_report(&info_a.id);
        let _ = service.close_with_report(&info_b.id);
        drop(wal_writer);
    }

    #[test]
    fn ds02_export_path_validation_matrix_and_component_prefix() {
        let work = tempfile::tempdir().expect("workdir");
        let sidecar = tempfile::tempdir().expect("sidecar");
        let case_dir = work.path().join("case");
        std::fs::create_dir_all(&case_dir).expect("create case dir");
        let db_path = case_dir.join("evidence.sqlite");
        seed_items_sqlite(&db_path, "matrix");
        let original_bytes = std::fs::read(&db_path).expect("read original");

        // Known sibling DB + companion must be protected even though not opened.
        let sibling_db = case_dir.join("ChatStorage.sqlite");
        let sibling_wal = case_dir.join("ChatStorage.sqlite-wal");
        std::fs::write(&sibling_db, b"synthetic sibling database").expect("write sibling db");
        std::fs::write(&sibling_wal, b"synthetic sibling wal").expect("write sibling wal");

        let copy_root = work.path().join("work_dir");
        let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
        let info = service
            .open(
                &db_path.to_string_lossy(),
                OpenMode::WorkingCopy {
                    copy_dir: Some(copy_root.to_string_lossy().into_owned()),
                },
            )
            .expect("open source");
        assert!(
            service
                .get_source(&info.id)
                .expect("source")
                .sibling_dbs
                .iter()
                .any(|path| path.ends_with("ChatStorage.sqlite")),
            "known sibling DB must be registered for protection"
        );
        let copy_dir = PathBuf::from(info.working_copy_dir.clone().expect("copy dir"));

        // Lexical `..` bypass with an existing intermediate directory.
        std::fs::create_dir_all(case_dir.join("sub")).expect("create sub");
        let traversal_existing = case_dir.join("sub").join("..").join("evidence.sqlite");
        assert!(
            matches!(
                service.export_guarded_text(&traversal_existing, b"evil", "timeline_csv"),
                Err(ServiceError::PermissionDenied(_))
            ),
            "sub/../evidence.sqlite must be rejected"
        );

        // Lexical `..` bypass through a non-existent intermediate directory.
        let traversal_missing = case_dir
            .join("missing_dir")
            .join("..")
            .join("evidence.sqlite");
        assert!(
            matches!(
                service.export_guarded_text(&traversal_missing, b"evil", "timeline_csv"),
                Err(ServiceError::PermissionDenied(_))
            ),
            "missing_dir/../evidence.sqlite must be rejected"
        );

        // Relative leading `..` escape must be rejected explicitly.
        assert!(
            matches!(
                service.export_guarded_text(Path::new("../escape.csv"), b"evil", "timeline_csv"),
                Err(ServiceError::PermissionDenied(_))
            ),
            "relative leading '..' escape must be rejected"
        );

        // Protected companion path (even if currently absent) and sibling DB + companions.
        let companion_wal = case_dir.join("evidence.sqlite-wal");
        assert!(matches!(
            service.export_guarded_text(&companion_wal, b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));
        assert!(matches!(
            service.export_guarded_text(&sibling_db, b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));
        assert!(matches!(
            service.export_guarded_text(&sibling_wal, b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));

        // Adjacent directory with same string prefix as copy_dir must NOT be rejected.
        let adjacent = copy_dir.with_file_name("copy_extra").join("out.csv");
        service
            .export_guarded_text(&adjacent, b"ok", "timeline_csv")
            .expect("adjacent copy_extra directory must not be treated as inside copy");
        assert!(adjacent.is_file());
        // But a path actually inside copy_dir must still be rejected.
        assert!(matches!(
            service.export_guarded_text(&copy_dir.join("evil.csv"), b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));

        // GLM-22: audit log and controlled sidecar/work directory are protected.
        let log_path = sidecar.path().join("sessions.jsonl");
        assert!(matches!(
            service.export_guarded_text(&log_path, b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));
        let sidecar_out = sidecar.path().join("sidecar_out.csv");
        assert!(matches!(
            service.export_guarded_text(&sidecar_out, b"evil", "timeline_csv"),
            Err(ServiceError::PermissionDenied(_))
        ));

        // GLM-20/21: export target must not point at an existing directory.
        assert!(matches!(
            service.export_guarded_text(&case_dir, b"evil", "timeline_csv"),
            Err(ServiceError::InvalidArgument(_))
        ));

        // Component-level helper check: work_dir_2 is not inside work_dir.
        let norm_case = normalize_path_for_compare(&case_dir);
        let norm_adjacent = normalize_path_for_compare(&work.path().join("case_2").join("out.csv"));
        assert!(!path_is_within_dir_platform(&norm_case, &norm_adjacent));
        assert!(path_is_within_dir_platform(
            &normalize_path_for_compare(&case_dir.join("inside.csv")),
            &norm_case
        ));

        assert_eq!(
            std::fs::read(&db_path).expect("re-read original"),
            original_bytes,
            "original evidence must remain untouched"
        );
        let _ = service.close_fast_on_exit(&info.id);
    }
}
