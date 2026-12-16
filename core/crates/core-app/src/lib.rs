//! Core service implementation for ForensicDB Viewer (M1).
//!
//! Combines evidence intake/working-copy isolation, format sniffing (SQLite,
//! plist and raw fallback), view-mode switching and an LRU-capped query store.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};
use forensic_db_byte_search::{search_bytes, search_reader, SearchOptions};
use forensic_db_evidence::EvidenceManager;
use forensic_db_export::{export_rows, ExportProvenance};
use forensic_db_filter::ast::Expr;
use forensic_db_filter::{compile_sqlite_where, eval_row, CompiledWhere, DEFAULT_TZ_OFFSET_SECS};
use forensic_db_format_detect::detect_file;
use forensic_db_format_leveldb::{
    entries_to_rows as leveldb_entries_to_rows, leveldb_dataset_schema, leveldb_dataset_summary,
    parse_sstable_file,
};
use forensic_db_format_mmkv::{
    mmkv_dataset_schema, mmkv_dataset_summary, parse_mmkv_file,
    records_to_rows as mmkv_records_to_rows,
};
use forensic_db_format_plist::{flatten_plist_rows, parse_plist_file};
use forensic_db_format_protobuf::decode_blob_chain;
use forensic_db_format_sqlite::{
    recover_deleted_fragments, RecoveredFragment, SqlitePageReader, SqliteSource,
};
use forensic_db_plugin_host::{
    builtin_profiles, discover_plugins, match_profiles, translate_offline, AppProfile,
    JsonRpcPluginClient, PluginManifest, TranslateRequest, TranslateResponse,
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
const QUERY_CACHE_CAPACITY: usize = 64;
const SEARCH_CACHE_CAPACITY: usize = 32;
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
        self.entries
            .retain(|_, entry| &entry.source_id != source_id);
        let entries = &self.entries;
        self.order.retain(|id| entries.contains_key(id));
    }
}

struct SearchSession {
    source_id: SourceId,
    cancel: Arc<AtomicBool>,
    hits: Vec<ByteSearchHit>,
}

struct SearchStore {
    entries: HashMap<SearchId, SearchSession>,
    order: VecDeque<SearchId>,
    capacity: usize,
}

impl SearchStore {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    fn insert(&mut self, id: SearchId, session: SearchSession) {
        while self.entries.len() >= self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.entries.remove(&oldest);
                }
                None => break,
            }
        }
        self.order.push_back(id.clone());
        self.entries.insert(id, session);
    }

    fn remove(&mut self, id: &SearchId) {
        self.entries.remove(id);
        self.order.retain(|existing| existing != id);
    }

    fn remove_source(&mut self, source_id: &SourceId) {
        self.entries
            .retain(|_, session| &session.source_id != source_id);
        let entries = &self.entries;
        self.order.retain(|id| entries.contains_key(id));
    }
}

/// M1 implementation of the stable [`Service`] contract.
pub struct CoreService {
    evidence: EvidenceManager,
    sources: RwLock<HashMap<SourceId, Arc<SourceEntry>>>,
    queries: Mutex<QueryStore>,
    searches: Mutex<SearchStore>,
    blobs: Mutex<HashMap<BlobRefId, SourceId>>,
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
        })
    }

    /// Block until the background original-evidence hash finishes.
    pub fn wait_hash(&self, source_id: &SourceId) -> Result<HashState, ServiceError> {
        self.evidence.wait_hash(source_id)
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

    /// Discover installed out-of-process plugins in `plugins_dir`.
    pub fn list_plugins(&self, plugins_dir: &Path) -> Vec<PluginManifest> {
        discover_plugins(plugins_dir)
    }

    /// Spawn a discovered plugin by `plugin_id`, invoke `method` with `params`
    /// over JSON-RPC 2.0 stdio, and return its result.
    pub fn call_plugin(
        &self,
        plugins_dir: &Path,
        plugin_id: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ServiceError> {
        let manifests = discover_plugins(plugins_dir);
        let manifest = manifests
            .into_iter()
            .find(|m| m.id == plugin_id)
            .ok_or_else(|| ServiceError::NotFound(format!("plugin not found: {plugin_id}")))?;
        let mut client = JsonRpcPluginClient::spawn(&manifest).map_err(ServiceError::Io)?;
        client.call(method, params).map_err(ServiceError::Io)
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
                supports_sqlcipher: false,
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

    fn read_blob_bytes(&self, blob_id: &BlobRefId) -> Result<Vec<u8>, ServiceError> {
        let source = self.find_blob_source(blob_id)?;
        let backend = read_lock(&source.backend, "backend")?;
        match &*backend {
            Backend::Sqlite(sqlite) => {
                let size = sqlite.blob_size(blob_id)?;
                let mut out = Vec::new();
                let mut offset = 0u64;
                while offset < size {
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
}

impl Service for CoreService {
    fn open(&self, path: &str, mode: OpenMode) -> Result<SourceInfo, ServiceError> {
        if path.trim().is_empty() {
            return Err(ServiceError::InvalidArgument(
                "evidence path must not be empty".to_string(),
            ));
        }
        let original_path = PathBuf::from(path);
        let prepared = self.evidence.open_evidence(&original_path, mode.clone())?;
        let source_id = prepared.source_id.clone();

        let detection = match detect_file(&prepared.open_path) {
            Ok(det) => det,
            Err(error) => {
                let _ = self.evidence.close_evidence(&source_id);
                return Err(ServiceError::Io(format!(
                    "failed to detect evidence format {}: {error}",
                    prepared.open_path.display()
                )));
            }
        };

        let built = match detection.format_id.as_str() {
            "sqlite3" => {
                let view_mode = match prepared.mode {
                    OpenMode::WorkingCopy { .. } => ViewMode::MainWithWal,
                    OpenMode::ZeroCopyImmutable => ViewMode::MainOnly,
                };
                let sqlite = SqliteSource::open(
                    source_id.clone(),
                    prepared.open_path.clone(),
                    view_mode.clone(),
                )?;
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
                Ok((Backend::Sqlite(sqlite), view_mode, "sqlite".to_string(), caps))
            }
            "bplist00" | "xml_plist" => {
                let tree = parse_plist_file(&prepared.open_path)?;
                let rows = flatten_plist_rows(&tree);
                let caps = ParserCapabilities {
                    supports_tables: true,
                    supports_tree: true,
                    supports_timestamp_hints: true,
                    ..ParserCapabilities::default()
                };
                Ok((
                    Backend::Plist { tree, rows },
                    ViewMode::MainWithWal,
                    "plist".to_string(),
                    caps,
                ))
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
                let _ = self.evidence.close_evidence(&source_id);
                return Err(error);
            }
        };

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
            view_mode: RwLock::new(view_mode),
            backend: RwLock::new(backend),
        });

        {
            let mut map = write_lock(&self.sources, "sources")?;
            map.insert(source_id, entry.clone());
        }
        self.build_info(&entry)
    }

    fn close(&self, source_id: &SourceId) -> Result<(), ServiceError> {
        let removed = {
            let mut map = write_lock(&self.sources, "sources")?;
            map.remove(source_id)
        };
        if removed.is_none() {
            return Err(ServiceError::NotFound(format!(
                "evidence source is not open: {source_id}"
            )));
        }
        drop(removed);

        let report = self.evidence.close_evidence(source_id)?;
        {
            let mut store = mutex_lock(&self.queries, "queries")?;
            store.remove_source(source_id);
        }
        {
            let mut store = mutex_lock(&self.searches, "searches")?;
            store.remove_source(source_id);
        }
        {
            let mut registry = mutex_lock(&self.blobs, "blobs")?;
            registry.retain(|_, registered| registered != source_id);
        }
        let _ = report;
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
                    None => {
                        let rows = collect_sqlite_rows(
                            sqlite,
                            &query.dataset_id,
                            &query.sort,
                            Some(query.cancel.clone()),
                        )?;
                        fetch_filtered_in_memory(
                            &rows,
                            filter,
                            cursor.as_deref(),
                            limit,
                            &query.sort,
                        )?
                    }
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
                    None => {
                        let rows = collect_sqlite_rows(
                            sqlite,
                            &query.dataset_id,
                            &[],
                            Some(query.cancel.clone()),
                        )?;
                        let (matched, _) = filter_rows(
                            &rows,
                            &filter.schema,
                            &filter.expr,
                            filter.tz_offset_secs,
                        );
                        Ok(exact_count(matched.len()))
                    }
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
                    );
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
        {
            let mut store = mutex_lock(&self.searches, "searches")?;
            store.insert(
                search_id.clone(),
                SearchSession {
                    source_id: source_id.clone(),
                    cancel: cancel.clone(),
                    hits: Vec::new(),
                },
            );
        }
        let options = SearchOptions::default();
        let search_result = match target {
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
                search_reader(
                    &mut file,
                    len,
                    &mode,
                    &options,
                    Some(cancel.as_ref()),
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
                    search_reader(
                        &mut file,
                        len,
                        &mode,
                        &options,
                        Some(cancel.as_ref()),
                    )
                } else {
                    let mut empty = io::Cursor::new(Vec::<u8>::new());
                    search_reader(
                        &mut empty,
                        0,
                        &mode,
                        &options,
                        Some(cancel.as_ref()),
                    )
                }
            }
            RawTarget::Blob(blob_id) => {
                let bytes = self.read_blob_bytes(blob_id)?;
                search_bytes(&bytes, &mode, &options, Some(cancel.as_ref()))
            }
        };
        let hits = match search_result {
            Ok(hits) => hits,
            Err(error) => {
                let mut store = mutex_lock(&self.searches, "searches")?;
                store.remove(&search_id);
                return Err(error);
            }
        };
        let hit_count = hits.len();
        {
            let mut store = mutex_lock(&self.searches, "searches")?;
            if let Some(session) = store.entries.get_mut(&search_id) {
                session.hits = hits;
            }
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
        let mut store = mutex_lock(&self.searches, "searches")?;
        let session = store
            .entries
            .get(search_id)
            .ok_or_else(|| ServiceError::NotFound(format!("search not found: {search_id}")))?;
        let total = session.hits.len();
        let start_u64 = u64::from(page) * u64::from(page_size);
        let start = usize::try_from(start_u64).unwrap_or(usize::MAX).min(total);
        let end = start.saturating_add(page_size as usize).min(total);
        let rows = session.hits[start..end].to_vec();
        let has_more = end < total;
        let next_cursor = has_more.then(|| (page + 1).to_string());
        if let Some(position) = store.order.iter().position(|id| id == search_id) {
            if let Some(found) = store.order.remove(position) {
                store.order.push_back(found);
            }
        }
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
        let schema = self.schema(&query.source_id, &query.dataset_id)?;
        let mut rows = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.fetch(query_id, cursor, STREAMING_SCAN_PAGE_SIZE as u32)?;
            rows.extend(page.rows);
            if rows.len() > MAX_EXPORT_ROWS {
                return Err(ServiceError::InvalidArgument(format!(
                    "export exceeds the maximum of {MAX_EXPORT_ROWS} rows"
                )));
            }
            if !page.has_more {
                break;
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let sha256 = Some(self.evidence.ensure_hash_ready(&query.source_id)?);
        let view_mode = read_lock(&source.view_mode, "view_mode")?.clone();
        let tz_offset_secs = query
            .filter
            .as_ref()
            .map(|filter| filter.tz_offset_secs)
            .unwrap_or(DEFAULT_TZ_OFFSET_SECS);
        let exported_count = options
            .limit
            .map(|limit| rows.len().min(usize::try_from(limit).unwrap_or(usize::MAX)))
            .unwrap_or(rows.len()) as u64;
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
            row_count: exported_count,
        };
        let result = export_rows(
            Path::new(&output_path),
            format,
            &schema,
            &rows,
            &options,
            &provenance,
            |blob_id| self.read_blob_bytes(blob_id),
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
        let original_path = PathBuf::from(path);
        let prepared = self.evidence.open_evidence(&original_path, mode.clone())?;
        let source_id = prepared.source_id.clone();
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
                let _ = self.evidence.close_evidence(&source_id);
                return Err(err);
            }
        };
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
            view_mode: RwLock::new(view_mode),
            backend: RwLock::new(Backend::Sqlite(sqlite)),
        });
        {
            let mut map = write_lock(&self.sources, "sources")?;
            map.insert(source_id, entry.clone());
        }
        self.build_info(&entry)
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
            Backend::Sqlite(sqlite) => sqlite.execute_readonly_sql(sql, limit),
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
        let bytes = match target {
            RawTarget::Blob(blob_id) => self.read_blob_bytes(blob_id)?,
            RawTarget::SourceMain(_) | RawTarget::SourceWal(_) => {
                let sz = self.raw_size(target)?.min(4 * 1024 * 1024) as usize;
                self.raw_read(target, 0, sz)?
            }
        };
        Ok(decode_blob_chain(&bytes, max_depth.clamp(1, 8) as usize))
    }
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

fn collect_sqlite_rows(
    sqlite: &SqliteSource,
    dataset: &DatasetId,
    sort: &[forensic_db_service::SortSpec],
    cancel: Option<Arc<AtomicBool>>,
) -> Result<Vec<RowData>, ServiceError> {
    let mut rows = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = sqlite.fetch_page(
            dataset,
            cursor.as_deref(),
            STREAMING_SCAN_PAGE_SIZE,
            sort,
            cancel.clone(),
            None,
        )?;
        rows.extend(page.rows);
        if !page.has_more {
            break;
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(rows)
}

fn filter_rows(
    rows: &[RowData],
    schema: &DatasetSchema,
    expr: &Expr,
    tz_offset_secs: i32,
) -> (Vec<RowData>, u64) {
    let mut matched = Vec::new();
    let mut type_mismatch_count = 0u64;
    for row in rows {
        let outcome = eval_row(expr, row, schema, tz_offset_secs);
        type_mismatch_count = type_mismatch_count.saturating_add(outcome.type_mismatches);
        if outcome.matched {
            matched.push(row.clone());
        }
    }
    (matched, type_mismatch_count)
}

fn fetch_filtered_in_memory(
    rows: &[RowData],
    filter: &QueryFilter,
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
    sort_rows(&mut ordered, &filter.schema.fields, sort)?;
    let (matched, type_mismatch_count) = filter_rows(
        &ordered,
        &filter.schema,
        &filter.expr,
        filter.tz_offset_secs,
    );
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
    use super::CoreService;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn core_service_is_send_and_sync() {
        assert_send_sync::<CoreService>();
    }
}
