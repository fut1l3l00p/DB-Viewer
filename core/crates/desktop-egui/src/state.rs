use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use eframe::egui::{self, TextureHandle};
use futileviewer_core::{CoreService, SearchStatus};
use futileviewer_evidence::AuditChainReport;
use futileviewer_format_sqlite::{RecoveredRecord, RecoveryReport, SqlCipherPreset};
use futileviewer_model::{ByteSpan, PageData, PageSummary, TimestampCandidate};
use futileviewer_plugin_host::{PluginInspectReport, PluginManifest};
use futileviewer_service::{
    BlobExportMode, ByteSearchHit, ByteSearchMode, CellValue, DatasetId, DatasetSchema,
    DatasetSummary, DecodeNode, EpochInfo, ExportFormat, ExportOptions, ExportResult,
    ExtractedString, FilterValidation, HashState, LocateResult, LogSearchMatch, LogSearchResult,
    OpenMode, PageResult, QueryId, QueryRequest, RawTarget, RowData, SearchId, Service,
    SessionEvent, SortDir, SortSpec, SourceId, SourceInfo, SqlCipherParams, SqlQueryResult,
    TreeNode, VerifyReport, ViewMode,
};

use crate::theme::{
    decode_wallpaper_image, probe_default_plugins_dir, probe_default_wallpaper,
    upload_wallpaper_texture, ThemeConfig, THEME_STORAGE_KEY,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModalResizeEdge {
    Left,
    Right,
    Top,
    Bottom,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CenterTab {
    Table,
    Tree,
    Hex,
    Log,
}

pub const HISTORY_STORAGE_KEY: &str = "futileviewer.egui.history.v1";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PluginRunRecord {
    pub plugin_id: String,
    pub method: String,
    /// K-10: Never persist raw plugin parameters (may contain paths, IDs, or secrets).
    #[serde(skip)]
    pub params_json: String,
    pub ok: bool,
    pub timestamp_label: String,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct LocalHistory {
    #[serde(default)]
    pub recent_files: Vec<String>,
    #[serde(default)]
    pub plugin_history: Vec<PluginRunRecord>,
}

impl LocalHistory {
    pub fn push_recent_file(&mut self, path: &str) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return;
        }
        self.recent_files.retain(|p| p != trimmed);
        self.recent_files.insert(0, trimmed.to_string());
        self.recent_files.truncate(15);
    }

    pub fn push_plugin_run(
        &mut self,
        plugin_id: String,
        method: String,
        params_json: String,
        ok: bool,
    ) {
        let ts_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let timestamp_label = format!("unix:{ts_secs}");
        self.plugin_history.insert(
            0,
            PluginRunRecord {
                plugin_id,
                method,
                params_json,
                ok,
                timestamp_label,
            },
        );
        self.plugin_history.truncate(20);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModalKind {
    PageExplorer,
    ByteSearch,
    SqlConsole,
    SqlCipher,
    Export,
    Plugin,
    Timeline,
    Diff,
    CommandPalette,
    Alias,
    SessionLog,
    Appearance,
}

impl ModalKind {
    pub fn id_str(self) -> &'static str {
        match self {
            Self::PageExplorer => "page_explorer",
            Self::ByteSearch => "byte_search",
            Self::SqlConsole => "sql_console",
            Self::SqlCipher => "sqlcipher",
            Self::Export => "export",
            Self::Plugin => "plugin",
            Self::Timeline => "timeline",
            Self::Diff => "diff",
            Self::CommandPalette => "command_palette",
            Self::Alias => "alias",
            Self::SessionLog => "session_log",
            Self::Appearance => "appearance",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub is_error: bool,
    pub message: String,
}

/// Marker inserted by the format-text streaming reader when a single line
/// exceeds the 256 KiB per-line cap (N-04).
pub const TRUNCATED_LINE_MARKER: &str = "[已截断，单行超过 256 KiB]";

/// Maximum bytes requested per string-extraction scan (N-11 item 9).
pub const STRING_SCAN_MAX_BYTES: u32 = 4 * 1024 * 1024;

/// Whether a cell's text contains the super-long-line truncation marker.
/// N-18: Fast tail check — avoid scanning multi-megabyte strings every frame.
pub fn cell_contains_truncated_line_marker(cell: &CellValue) -> bool {
    matches!(cell, CellValue::Text(s) if s.ends_with(TRUNCATED_LINE_MARKER))
}

/// Count cells across a page carrying the truncation marker (N-04).
pub fn count_truncated_line_cells(rows: &[RowData]) -> usize {
    rows.iter()
        .map(|row| {
            row.values
                .iter()
                .filter(|cell| cell_contains_truncated_line_marker(cell))
                .count()
        })
        .sum()
}

/// Whether a page advertises and can actually load a following page (N-04).
pub fn page_has_next_page(page: &PageResult<RowData>) -> bool {
    page.has_more && page.next_cursor.is_some()
}

/// N-05 recovery strategy: prefer targeted `(table, rowid)` lookup over
/// passing the tombstone token as a server-side text filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TombstoneRecoveryPlan {
    Targeted {
        query: Option<String>,
        target_table: Option<String>,
        target_rowid: Option<i64>,
    },
    Filtered {
        query: Option<String>,
    },
}

pub fn plan_tombstone_recovery(
    token: Option<String>,
    resolved_table: Option<String>,
    entity_pk: Option<i64>,
) -> TombstoneRecoveryPlan {
    if resolved_table.is_some() || entity_pk.is_some() {
        TombstoneRecoveryPlan::Targeted {
            query: None,
            target_table: resolved_table,
            target_rowid: entity_pk,
        }
    } else {
        TombstoneRecoveryPlan::Filtered {
            query: token.filter(|s| !s.trim().is_empty()),
        }
    }
}

/// CoreData `ACHANGE` row context with automatically extracted `ZTOMBSTONE*` values (E-09).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TombstoneContext {
    pub entity_id: Option<i64>,
    pub entity_pk: i64,
    pub change_type: Option<i64>,
    pub resolved_table: Option<String>,
    pub tombstone_values: Vec<(String, String)>,
    pub best_token: Option<String>,
}

/// Strictly partitioned tombstone restore view (E-09).
#[derive(Clone, Debug)]
pub struct TombstoneRestoreView {
    pub entity_id: Option<i64>,
    pub entity_pk: i64,
    pub resolved_table: Option<String>,
    pub query_token: Option<String>,
    /// Whether `query_token` was actually sent as a server-side filter.
    pub used_token_filter: bool,
    /// Live row fetched directly from `resolved_table WHERE Z_PK = entity_pk` (if still present).
    pub live_row: Option<Vec<(String, String)>>,
    /// Exact matches: ONLY populated when `resolved_table.is_some()` AND table + rowid match.
    pub exact_matches: Vec<RecoveredRecord>,
    /// Freeblock records from the exact same table whose rowid header was overwritten (`rowid == -1`).
    pub same_table_freeblock_matches: Vec<RecoveredRecord>,
    /// Rowid matches when table name could not be resolved (NEVER shown as exact match).
    pub unresolved_table_matches: Vec<RecoveredRecord>,
    /// Other records sharing the tombstone token.
    pub fallback_candidates: Vec<RecoveredRecord>,
    pub truncated: bool,
}

/// Export binding tuple preventing cross-dataset export mismatch (E-04).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundQuery {
    pub source_id: SourceId,
    pub dataset_id: DatasetId,
    pub query_id: QueryId,
    pub table_req_id: u64,
}

pub const TIMEZONE_OPTIONS: [(&str, i32); 6] = [
    ("UTC+8 (北京/台北)", 28_800),
    ("UTC+0 (格林威治)", 0),
    ("UTC+9 (东京/首尔)", 32_400),
    ("UTC+1 (中欧)", 3_600),
    ("UTC-5 (美东)", -18_000),
    ("UTC-8 (美西)", -28_800),
];

pub fn timezone_label(offset_secs: i32) -> String {
    let hours = offset_secs / 3600;
    if hours >= 0 {
        format!("UTC+{hours}")
    } else {
        format!("UTC{hours}")
    }
}

/// Run a background computation with panic isolation; panics become a normal
/// `Err(String)` so loading flags are reset and a toast is shown by the handler.
fn run_guarded_bg<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err("后台任务异常终止（panic）".to_string()),
    }
}

/// Panic-isolated wrapper for background tasks returning composite values.
fn catch_bg<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .map_err(|_| "后台任务异常终止（panic）".to_string())
}

#[allow(clippy::large_enum_variant)]
pub enum BgResult {
    WallpaperLoaded {
        key: String,
        result: Result<egui::ColorImage, String>,
    },
    OpenedSource {
        result: Result<SourceInfo, String>,
    },
    ClosedSource {
        source_id: SourceId,
        result: Result<VerifyReport, String>,
    },
    ViewModeChanged {
        source_id: SourceId,
        result: Result<SourceInfo, String>,
    },
    FilterValidated {
        req_id: u64,
        source_id: SourceId,
        dataset_id: DatasetId,
        result: Option<FilterValidation>,
    },
    LoadedSourceMeta {
        req_id: u64,
        source_id: SourceId,
        datasets: Result<Vec<DatasetSummary>, String>,
        hash: Option<HashState>,
        coredata_entities: HashMap<i64, String>,
    },
    LoadedTable {
        req_id: u64,
        source_id: SourceId,
        dataset_id: DatasetId,
        schema: Result<DatasetSchema, String>,
        query_id: Option<QueryId>,
        page: Result<PageResult<RowData>, String>,
    },
    LoadedTree {
        req_id: u64,
        source_id: SourceId,
        dataset_id: DatasetId,
        tree: Result<TreeNode, String>,
    },
    LoadedHex {
        req_id: u64,
        target: RawTarget,
        offset: u64,
        total_size: u64,
        bytes: Result<Vec<u8>, String>,
    },
    ExtractedStrings {
        req_id: u64,
        target: RawTarget,
        result: Result<Vec<ExtractedString>, String>,
    },
    LogSearched {
        req_id: u64,
        source_id: SourceId,
        result: Result<LogSearchResult, String>,
    },
    LogWindowLoaded {
        req_id: u64,
        source_id: SourceId,
        result: Result<Vec<LogSearchMatch>, String>,
    },
    BlobDecoded {
        req_id: u64,
        descriptor_gen: Option<u64>,
        msg_name: Option<String>,
        target: RawTarget,
        result: Result<Vec<DecodeNode>, String>,
    },
    PbDescriptorLoaded {
        gen: u64,
        path: String,
        result: Result<Vec<String>, String>,
    },
    TimelineFileLoaded {
        req_id: u64,
        result: Result<crate::timeline::TimelineParseResult, String>,
    },
    TimelineExported {
        count: usize,
        path: String,
        result: Result<String, String>,
    },
    RowLocated {
        req_id: u64,
        source_id: SourceId,
        dataset_id: DatasetId,
        result: Result<LocateResult, String>,
    },
    PagesLoaded {
        req_id: u64,
        source_id: SourceId,
        start_page: u32,
        pages: Result<Vec<PageSummary>, String>,
    },
    PageDetailLoaded {
        req_id: u64,
        source_id: SourceId,
        page: Result<PageData, String>,
    },
    RecoveryLoaded {
        req_id: u64,
        source_id: SourceId,
        query: String,
        result: Result<RecoveryReport, String>,
    },
    TombstoneRestored {
        req_id: u64,
        source_id: SourceId,
        result: Result<TombstoneRestoreView, String>,
    },
    ByteSearchStarted {
        req_id: u64,
        source_id: SourceId,
        target: RawTarget,
        result: Result<SearchId, String>,
    },
    ByteSearchPolled {
        req_id: u64,
        source_id: SourceId,
        search_id: SearchId,
        page: u32,
        status: Result<SearchStatus, String>,
        hits: Option<Result<PageResult<ByteSearchHit>, String>>,
    },
    SqlExecuted {
        req_id: u64,
        source_id: SourceId,
        result: Result<SqlQueryResult, String>,
    },
    Exported {
        result: Result<ExportResult, String>,
    },
    Verified {
        source_id: SourceId,
        result: Result<VerifyReport, String>,
    },
    HashReady {
        source_id: SourceId,
        state: HashState,
    },
    SessionLogLoaded {
        events: Result<Vec<SessionEvent>, String>,
        chain: Result<AuditChainReport, String>,
    },
    PluginsDiscovered {
        manifests: Vec<PluginManifest>,
        reports: Vec<PluginInspectReport>,
    },
    PluginCalled {
        plugin_id: String,
        method: String,
        params_json: String,
        result: Result<serde_json::Value, String>,
    },
    TableDiffLoaded {
        req_id: u64,
        source_id: SourceId,
        params: crate::diff_view::DiffTableParams,
        left_has_more: bool,
        right_has_more: bool,
        result: Result<crate::diff_view::TableDiffReport, String>,
    },
    RecordDiffLiveLoaded {
        req_id: u64,
        source_id: SourceId,
        identity: crate::diff_view::RecoveryRecordIdentity,
        result: Result<Vec<(String, crate::diff_view::DiffValue)>, String>,
    },
}

pub struct FutileViewerApp {
    pub service: Option<Arc<CoreService>>,
    pub init_error: Option<String>,
    pub tx: mpsc::Sender<BgResult>,
    pub rx: mpsc::Receiver<BgResult>,
    pub sources_closed_on_exit: bool,

    pub theme: ThemeConfig,
    pub wallpaper_tex: Option<TextureHandle>,
    pub wallpaper_loaded_key: String,
    /// N-24: Generation counter so superseded wallpaper decode/blur threads abort early.
    pub wallpaper_gen: Arc<std::sync::atomic::AtomicU64>,
    /// Cached timestamp epoch catalog populated once when the service initializes (N-11 item 10).
    pub timestamp_epochs: Vec<EpochInfo>,
    /// One-shot safeguard against abnormally tiny initial viewport sizes.
    pub startup_size_checked: bool,
    /// Measured titlebar bottom offset so floating overlays/modals never overlap the top bar.
    pub titlebar_height: f32,
    /// Transient state for edge-hover auto-reveal sidebars (when unpinned).
    pub sidebar_peek_open: bool,
    pub inspector_peek_open: bool,
    pub sidebar_enter_at: Option<Instant>,
    pub inspector_enter_at: Option<Instant>,
    pub sidebar_leave_at: Option<Instant>,
    pub inspector_leave_at: Option<Instant>,
    pub sidebar_hover_rect: Option<egui::Rect>,
    pub inspector_hover_rect: Option<egui::Rect>,
    /// Per-modal dragged/resized rectangles (custom 4-edge resize + header-only drag, N-40).
    pub modal_rects: HashMap<&'static str, egui::Rect>,
    /// Active custom modal edge/corner resize drag: `(edge, pointer_start, rect_start)`.
    pub modal_resize_drag: Option<(ModalResizeEdge, egui::Pos2, egui::Rect)>,

    // Open options
    pub zero_copy_mode: bool,
    pub auto_link_companions: bool,
    pub opening_source: bool,
    pub closing_source: bool,
    pub switching_view_mode: bool,

    // Sources & datasets
    pub sources: Vec<SourceInfo>,
    pub active_source_id: Option<SourceId>,
    /// Monotonic request id for `select_source` metadata loads (N-11 item 1).
    pub source_meta_req_id: u64,
    pub datasets: Vec<DatasetSummary>,
    pub dataset_filter: String,
    pub active_dataset_id: Option<DatasetId>,
    pub hash_states: HashMap<String, HashState>,
    /// CoreData `Z_PRIMARYKEY` mapping (`Z_ENT` -> `Z<NAME>` table) per source.
    pub coredata_entities: HashMap<String, HashMap<i64, String>>,

    // Center workspace
    pub center_tab: CenterTab,
    pub active_modal: Option<ModalKind>,
    pub toast: Option<Toast>,

    // Table view state (Arc-wrapped to eliminate per-frame deep clones, E-11)
    pub table_req_id: u64,
    pub table_loading: bool,
    pub bound_query: Option<BoundQuery>,
    pub active_schema: Option<Arc<DatasetSchema>>,
    pub rows_page: Option<Arc<PageResult<RowData>>>,
    pub cursor_stack: Vec<Option<String>>,
    pub current_cursor: Option<String>,
    pub page_limit: u32,
    pub filter_input: String,
    pub applied_filter: String,
    pub filter_validate_req_id: u64,
    pub filter_dirty_since: Option<Instant>,
    pub filter_validation: Option<FilterValidation>,
    pub sort_specs: Vec<SortSpec>,
    pub selected_row_idx: Option<usize>,
    pub selected_cell: Option<(usize, usize)>,

    // Tree view state
    pub tree_req_id: u64,
    pub tree_loading: bool,
    pub tree_root: Option<Arc<TreeNode>>,

    // Hex view state (A-13 default target + A-16 target-bound highlights)
    pub hex_req_id: u64,
    pub hex_loading: bool,
    pub hex_target: Option<RawTarget>,
    pub hex_offset: u64,
    pub hex_offset_input: String,
    pub hex_page_size: usize,
    pub hex_total_size: u64,
    pub hex_bytes: Vec<u8>,
    pub hex_highlights: Option<(RawTarget, Vec<ByteSpan>)>,

    // String extraction (A-07 req_id + A-09 truncated/utf-16be)
    pub strings_req_id: u64,
    pub strings_loading: bool,
    pub strings_encoding: String,
    pub strings_min_len: usize,
    pub strings_filter: String,
    pub extracted_strings: Vec<ExtractedString>,
    /// GLM-35: Precomputed lowercase text parallel to `extracted_strings`.
    pub extracted_strings_lower: Vec<String>,
    pub strings_scan_offset: Option<u64>,

    // Log search state (A-03 / E-08 real cancel + before/after context)
    pub log_req_id: u64,
    pub log_loading: bool,
    pub log_cancel: Arc<AtomicBool>,
    pub log_query: String,
    pub log_regex: bool,
    pub log_ignore_case: bool,
    pub log_strip_ansi: bool,
    pub log_result: Option<LogSearchResult>,
    pub log_window_req_id: u64,
    pub log_window: Vec<LogSearchMatch>,

    // Inspector state (A-05 / E-09 exact tombstone + E-11 cached timestamps & text truncation)
    pub manual_epoch: String,
    pub tz_offset_secs: i32,
    pub cached_ts_row_key: Option<(u64, usize, String, i32)>,
    pub cached_row_timestamps: Vec<Vec<TimestampCandidate>>,
    pub expanded_text_fields: HashSet<usize>,
    /// N-18: Cached `(char_count, preview)` per field index so inspector never rescans MB text per frame.
    pub cached_inspector_text: HashMap<usize, (usize, String)>,
    pub blob_decode_req_id: u64,
    pub blob_decode_loading: bool,
    pub blob_decode_target: Option<RawTarget>,
    pub blob_decode_nodes: Vec<DecodeNode>,
    pub tombstone_req_id: u64,
    pub tombstone_loading: bool,
    pub tombstone_view: Option<TombstoneRestoreView>,
    pub row_locate_req_id: u64,

    // Aliases (A-18 safe HashMap)
    pub aliases: HashMap<String, String>,
    pub alias_new_key: String,
    pub alias_new_val: String,

    // PageExplorer & Recovery modal (A-04 + A-17 + A-22 + E-10)
    pub pages_req_id: u64,
    pub pages_loading: bool,
    pub pages_start: u32,
    pub pages_list: Vec<PageSummary>,
    pub selected_page_no: Option<u32>,
    pub page_detail_req_id: u64,
    pub page_detail_loading: bool,
    pub page_detail: Option<Arc<PageData>>,
    pub recovery_req_id: u64,
    pub recovering: bool,
    pub recovery_query: String,
    pub recovery_applied_query: String,
    pub recovery_max_pages: u32,
    pub recovery_max_results: usize,
    pub recovery_tab: usize, // 0 = records, 1 = fragments, 2 = pages
    pub recovery_report: Option<Arc<RecoveryReport>>,

    // ByteSearch modal (E-02 single-flight timer poll + dedup)
    pub search_req_id: u64,
    pub search_target_kind: usize, // 0 = Main, 1 = WAL
    pub search_mode_kind: usize,   // 0 = Text, 1 = Hex, 2 = Regex
    pub search_query: String,
    pub search_ignore_case: bool,
    pub active_search_id: Option<SearchId>,
    pub active_search_target: Option<RawTarget>,
    pub search_status: Option<SearchStatus>,
    pub search_hits: Vec<ByteSearchHit>,
    pub search_loaded_pages: HashSet<u32>,
    pub search_page: u32,
    pub search_has_more: bool,
    pub search_poll_inflight: bool,
    pub search_next_poll_at: Option<Instant>,

    // SqlConsole modal (E-01 cancellable + deadline)
    pub sql_req_id: u64,
    pub sql_loading: bool,
    pub sql_cancel: Arc<AtomicBool>,
    pub sql_input: String,
    pub sql_limit: u32,
    pub sql_result: Option<Arc<SqlQueryResult>>,

    // SqlCipher modal (E-07 explicit raw_hex_key)
    pub sqlcipher_presets: Vec<SqlCipherPreset>,
    pub sqlcipher_selected_preset: usize,
    pub sqlcipher_path: String,
    pub sqlcipher_key: String,
    pub sqlcipher_raw_hex: bool,
    pub sqlcipher_kdf_iter: String,
    pub sqlcipher_page_size: String,
    pub sqlcipher_hmac_algo: String,
    pub sqlcipher_kdf_algo: String,

    // Export modal
    pub export_format: ExportFormat,
    pub export_blob_mode: BlobExportMode,
    pub export_out_path: String,
    pub exporting: bool,
    pub last_export: Option<ExportResult>,

    // Plugin modal
    pub plugins_dir: String,
    pub plugins: Vec<PluginManifest>,
    pub plugin_reports: Vec<PluginInspectReport>,
    pub selected_plugin_idx: Option<usize>,
    pub plugin_method: String,
    pub plugin_params_json: String,
    pub plugin_output: String,
    pub plugin_running: bool,

    // Timeline modal (v0.4.0)
    pub timeline_events: Vec<crate::timeline::TimelineEvent>,
    pub timeline_load_req_id: u64,
    pub timeline_loading: bool,
    pub timeline_truncated: bool,
    pub timeline_events_version: u64,
    pub timeline_derived_cache: crate::timeline::TimelineDerivedCache,
    pub timeline_export_shared: Option<Arc<Vec<crate::timeline::TimelineEvent>>>,
    pub timeline_day_filter: Option<String>,
    pub timeline_source_filter: String,
    pub timeline_category_filter: String,
    pub timeline_query: String,
    pub timeline_range_start: usize,
    pub timeline_range_end: usize,

    // Protobuf FileDescriptorSet (.binpb) GUI import (v0.4.0 / K-05 / K-06)
    pub pb_descriptor_gen: u64,
    pub pb_descriptor_loading: bool,
    pub pb_descriptor_path: String,
    pub pb_descriptor_messages: Vec<String>,
    pub pb_descriptor_selected_msg: String,

    // Diff view modal (v0.4.0 / K-04)
    pub diff_req_id: u64,
    pub diff_mode: usize,
    pub diff_left_dataset: String,
    pub diff_right_dataset: String,
    pub diff_key_col: String,
    pub diff_only_changes: bool,
    pub diff_loading: bool,
    pub diff_table_entries: Vec<crate::diff_view::DiffRowEntry>,
    pub diff_table_warnings: (usize, usize, usize),
    pub diff_table_params: Option<crate::diff_view::DiffTableParams>,
    pub diff_table_has_more: (bool, bool),
    pub diff_selected_rec_idx: Option<usize>,
    pub diff_selected_rec_identity: Option<crate::diff_view::RecoveryRecordIdentity>,
    pub diff_record_live: Vec<(String, crate::diff_view::DiffValue)>,
    pub diff_record_error: Option<String>,

    // Local-only recent files & plugin run history + Command palette (v0.4.0)
    pub local_history: LocalHistory,
    pub palette_query: String,

    // SessionLog modal
    pub session_events: Vec<SessionEvent>,
    pub audit_chain: Option<AuditChainReport>,
}

impl FutileViewerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        crate::theme::setup_fonts(&cc.egui_ctx);

        // E-12: Restore persisted theme if available
        let theme: ThemeConfig = cc
            .storage
            .and_then(|s| s.get_string(THEME_STORAGE_KEY))
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let local_history: LocalHistory = cc
            .storage
            .and_then(|s| s.get_string(HISTORY_STORAGE_KEY))
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        crate::theme::apply_visuals(&cc.egui_ctx, &theme);

        // E-12: Graceful startup error handling (no panic on CoreService::new)
        let (service, init_error, sqlcipher_presets, timestamp_epochs) =
            match CoreService::new(None) {
                Ok(svc) => {
                    let presets = svc.sqlcipher_presets();
                    let epochs = svc.timestamp_epochs();
                    (Some(Arc::new(svc)), None, presets, epochs)
                }
                Err(e) => (
                    None,
                    Some(format!("初始化核心服务失败: {e}")),
                    Vec::new(),
                    Vec::new(),
                ),
            };

        let (tx, rx) = mpsc::channel();
        let plugins_dir = probe_default_plugins_dir();

        let mut app = Self {
            service,
            init_error,
            tx,
            rx,
            sources_closed_on_exit: false,
            theme,
            wallpaper_tex: None,
            wallpaper_loaded_key: String::new(),
            wallpaper_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            timestamp_epochs,
            startup_size_checked: false,
            titlebar_height: 44.0,
            sidebar_peek_open: false,
            inspector_peek_open: false,
            sidebar_enter_at: None,
            inspector_enter_at: None,
            sidebar_leave_at: None,
            inspector_leave_at: None,
            sidebar_hover_rect: None,
            inspector_hover_rect: None,
            modal_rects: HashMap::new(),
            modal_resize_drag: None,
            zero_copy_mode: false,
            auto_link_companions: true,
            opening_source: false,
            closing_source: false,
            switching_view_mode: false,
            sources: Vec::new(),
            active_source_id: None,
            source_meta_req_id: 0,
            datasets: Vec::new(),
            dataset_filter: String::new(),
            active_dataset_id: None,
            hash_states: HashMap::new(),
            coredata_entities: HashMap::new(),
            center_tab: CenterTab::Table,
            active_modal: None,
            toast: None,
            table_req_id: 0,
            table_loading: false,
            bound_query: None,
            active_schema: None,
            rows_page: None,
            cursor_stack: Vec::new(),
            current_cursor: None,
            page_limit: 100,
            filter_input: String::new(),
            applied_filter: String::new(),
            filter_validate_req_id: 0,
            filter_dirty_since: None,
            filter_validation: None,
            sort_specs: Vec::new(),
            selected_row_idx: None,
            selected_cell: None,
            tree_req_id: 0,
            tree_loading: false,
            tree_root: None,
            hex_req_id: 0,
            hex_loading: false,
            hex_target: None,
            hex_offset: 0,
            hex_offset_input: "0x0".to_string(),
            hex_page_size: 4096,
            hex_total_size: 0,
            hex_bytes: Vec::new(),
            hex_highlights: None,
            strings_req_id: 0,
            strings_loading: false,
            strings_encoding: "utf-8".to_string(),
            strings_min_len: 4,
            strings_filter: String::new(),
            extracted_strings: Vec::new(),
            extracted_strings_lower: Vec::new(),
            strings_scan_offset: None,
            log_req_id: 0,
            log_loading: false,
            log_cancel: Arc::new(AtomicBool::new(false)),
            log_query: String::new(),
            log_regex: false,
            log_ignore_case: true,
            log_strip_ansi: true,
            log_result: None,
            log_window_req_id: 0,
            log_window: Vec::new(),
            manual_epoch: "auto".to_string(),
            tz_offset_secs: 28_800,
            cached_ts_row_key: None,
            cached_row_timestamps: Vec::new(),
            expanded_text_fields: HashSet::new(),
            cached_inspector_text: HashMap::new(),
            blob_decode_req_id: 0,
            blob_decode_loading: false,
            blob_decode_target: None,
            blob_decode_nodes: Vec::new(),
            tombstone_req_id: 0,
            tombstone_loading: false,
            tombstone_view: None,
            row_locate_req_id: 0,
            aliases: HashMap::new(),
            alias_new_key: String::new(),
            alias_new_val: String::new(),
            pages_req_id: 0,
            pages_loading: false,
            pages_start: 1,
            pages_list: Vec::new(),
            selected_page_no: None,
            page_detail_req_id: 0,
            page_detail_loading: false,
            page_detail: None,
            recovery_req_id: 0,
            recovering: false,
            recovery_query: String::new(),
            recovery_applied_query: String::new(),
            recovery_max_pages: 4096,
            recovery_max_results: 500,
            recovery_tab: 0,
            recovery_report: None,
            search_req_id: 0,
            search_target_kind: 0,
            search_mode_kind: 0,
            search_query: String::new(),
            search_ignore_case: true,
            active_search_id: None,
            active_search_target: None,
            search_status: None,
            search_hits: Vec::new(),
            search_loaded_pages: HashSet::new(),
            search_page: 0,
            search_has_more: false,
            search_poll_inflight: false,
            search_next_poll_at: None,
            sql_req_id: 0,
            sql_loading: false,
            sql_cancel: Arc::new(AtomicBool::new(false)),
            sql_input:
                "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') LIMIT 50;"
                    .to_string(),
            sql_limit: 500,
            sql_result: None,
            sqlcipher_presets,
            sqlcipher_selected_preset: 0,
            sqlcipher_path: String::new(),
            sqlcipher_key: String::new(),
            sqlcipher_raw_hex: false,
            sqlcipher_kdf_iter: String::new(),
            sqlcipher_page_size: String::new(),
            sqlcipher_hmac_algo: String::new(),
            sqlcipher_kdf_algo: String::new(),
            export_format: ExportFormat::Csv,
            export_blob_mode: BlobExportMode::Hex,
            export_out_path: String::new(),
            exporting: false,
            last_export: None,
            plugins_dir,
            plugins: Vec::new(),
            plugin_reports: Vec::new(),
            selected_plugin_idx: None,
            plugin_method: "plugin.info".to_string(),
            plugin_params_json: "{}".to_string(),
            plugin_output: String::new(),
            plugin_running: false,
            timeline_events: Vec::new(),
            timeline_load_req_id: 0,
            timeline_loading: false,
            timeline_truncated: false,
            timeline_events_version: 0,
            timeline_derived_cache: crate::timeline::TimelineDerivedCache::default(),
            timeline_export_shared: None,
            timeline_day_filter: None,
            timeline_source_filter: String::new(),
            timeline_category_filter: String::new(),
            timeline_query: String::new(),
            timeline_range_start: 0,
            timeline_range_end: usize::MAX,
            pb_descriptor_gen: 0,
            pb_descriptor_loading: false,
            pb_descriptor_path: String::new(),
            pb_descriptor_messages: Vec::new(),
            pb_descriptor_selected_msg: String::new(),
            diff_req_id: 0,
            diff_mode: 0,
            diff_left_dataset: String::new(),
            diff_right_dataset: String::new(),
            diff_key_col: "rowid".to_string(),
            diff_only_changes: true,
            diff_loading: false,
            diff_table_entries: Vec::new(),
            diff_table_warnings: (0, 0, 0),
            diff_table_params: None,
            diff_table_has_more: (false, false),
            diff_selected_rec_idx: None,
            diff_selected_rec_identity: None,
            diff_record_live: Vec::new(),
            diff_record_error: None,
            local_history,
            palette_query: String::new(),
            session_events: Vec::new(),
            audit_chain: None,
        };
        app.sync_wallpaper_async(&cc.egui_ctx);
        app
    }

    #[cfg(test)]
    pub fn new_headless_for_test() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            service: None,
            init_error: None,
            tx,
            rx,
            sources_closed_on_exit: true,
            theme: ThemeConfig::default(),
            wallpaper_tex: None,
            wallpaper_loaded_key: String::new(),
            wallpaper_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            timestamp_epochs: Vec::new(),
            startup_size_checked: true,
            titlebar_height: 44.0,
            sidebar_peek_open: false,
            inspector_peek_open: false,
            sidebar_enter_at: None,
            inspector_enter_at: None,
            sidebar_leave_at: None,
            inspector_leave_at: None,
            sidebar_hover_rect: None,
            inspector_hover_rect: None,
            modal_rects: HashMap::new(),
            modal_resize_drag: None,
            zero_copy_mode: false,
            auto_link_companions: true,
            opening_source: false,
            closing_source: false,
            switching_view_mode: false,
            sources: Vec::new(),
            active_source_id: None,
            source_meta_req_id: 0,
            datasets: Vec::new(),
            dataset_filter: String::new(),
            active_dataset_id: None,
            hash_states: HashMap::new(),
            coredata_entities: HashMap::new(),
            center_tab: CenterTab::Table,
            active_modal: None,
            toast: None,
            table_req_id: 0,
            table_loading: false,
            bound_query: None,
            active_schema: None,
            rows_page: None,
            cursor_stack: Vec::new(),
            current_cursor: None,
            page_limit: 100,
            filter_input: String::new(),
            applied_filter: String::new(),
            filter_validate_req_id: 0,
            filter_dirty_since: None,
            filter_validation: None,
            sort_specs: Vec::new(),
            selected_row_idx: None,
            selected_cell: None,
            tree_req_id: 0,
            tree_loading: false,
            tree_root: None,
            hex_req_id: 0,
            hex_loading: false,
            hex_target: None,
            hex_offset: 0,
            hex_offset_input: "0".to_string(),
            hex_page_size: 4096,
            hex_total_size: 0,
            hex_bytes: Vec::new(),
            hex_highlights: None,
            strings_req_id: 0,
            strings_loading: false,
            strings_encoding: "utf-8".to_string(),
            strings_min_len: 4,
            strings_filter: String::new(),
            extracted_strings: Vec::new(),
            extracted_strings_lower: Vec::new(),
            strings_scan_offset: None,
            log_req_id: 0,
            log_loading: false,
            log_cancel: Arc::new(AtomicBool::new(false)),
            log_query: String::new(),
            log_regex: false,
            log_ignore_case: true,
            log_strip_ansi: true,
            log_result: None,
            log_window_req_id: 0,
            log_window: Vec::new(),
            manual_epoch: "auto".to_string(),
            tz_offset_secs: 28_800,
            cached_ts_row_key: None,
            cached_row_timestamps: Vec::new(),
            expanded_text_fields: HashSet::new(),
            cached_inspector_text: HashMap::new(),
            blob_decode_req_id: 0,
            blob_decode_loading: false,
            blob_decode_target: None,
            blob_decode_nodes: Vec::new(),
            tombstone_req_id: 0,
            tombstone_loading: false,
            tombstone_view: None,
            row_locate_req_id: 0,
            aliases: HashMap::new(),
            alias_new_key: String::new(),
            alias_new_val: String::new(),
            pages_req_id: 0,
            pages_loading: false,
            pages_start: 1,
            pages_list: Vec::new(),
            selected_page_no: None,
            page_detail_req_id: 0,
            page_detail_loading: false,
            page_detail: None,
            recovery_req_id: 0,
            recovering: false,
            recovery_query: String::new(),
            recovery_applied_query: String::new(),
            recovery_max_pages: 4096,
            recovery_max_results: 500,
            recovery_tab: 0,
            recovery_report: None,
            search_req_id: 0,
            search_target_kind: 0,
            search_mode_kind: 0,
            search_query: String::new(),
            search_ignore_case: true,
            active_search_id: None,
            active_search_target: None,
            search_status: None,
            search_hits: Vec::new(),
            search_loaded_pages: HashSet::new(),
            search_page: 0,
            search_has_more: false,
            search_poll_inflight: false,
            search_next_poll_at: None,
            sql_req_id: 0,
            sql_loading: false,
            sql_cancel: Arc::new(AtomicBool::new(false)),
            sql_input: String::new(),
            sql_limit: 500,
            sql_result: None,
            sqlcipher_presets: Vec::new(),
            sqlcipher_selected_preset: 0,
            sqlcipher_path: String::new(),
            sqlcipher_key: String::new(),
            sqlcipher_raw_hex: false,
            sqlcipher_kdf_iter: String::new(),
            sqlcipher_page_size: String::new(),
            sqlcipher_hmac_algo: String::new(),
            sqlcipher_kdf_algo: String::new(),
            export_format: ExportFormat::Csv,
            export_blob_mode: BlobExportMode::Hex,
            export_out_path: String::new(),
            exporting: false,
            last_export: None,
            plugins_dir: String::new(),
            plugins: Vec::new(),
            plugin_reports: Vec::new(),
            selected_plugin_idx: None,
            plugin_method: "plugin.info".to_string(),
            plugin_params_json: "{}".to_string(),
            plugin_output: String::new(),
            plugin_running: false,
            timeline_events: Vec::new(),
            timeline_load_req_id: 0,
            timeline_loading: false,
            timeline_truncated: false,
            timeline_events_version: 0,
            timeline_derived_cache: crate::timeline::TimelineDerivedCache::default(),
            timeline_export_shared: None,
            timeline_day_filter: None,
            timeline_source_filter: String::new(),
            timeline_category_filter: String::new(),
            timeline_query: String::new(),
            timeline_range_start: 0,
            timeline_range_end: usize::MAX,
            pb_descriptor_gen: 0,
            pb_descriptor_loading: false,
            pb_descriptor_path: String::new(),
            pb_descriptor_messages: Vec::new(),
            pb_descriptor_selected_msg: String::new(),
            diff_req_id: 0,
            diff_mode: 0,
            diff_left_dataset: String::new(),
            diff_right_dataset: String::new(),
            diff_key_col: "rowid".to_string(),
            diff_only_changes: true,
            diff_loading: false,
            diff_table_entries: Vec::new(),
            diff_table_warnings: (0, 0, 0),
            diff_table_params: None,
            diff_table_has_more: (false, false),
            diff_selected_rec_idx: None,
            diff_selected_rec_identity: None,
            diff_record_live: Vec::new(),
            diff_record_error: None,
            local_history: LocalHistory::default(),
            palette_query: String::new(),
            session_events: Vec::new(),
            audit_chain: None,
        }
    }

    pub fn service_arc(&self) -> Option<Arc<CoreService>> {
        self.service.clone()
    }

    /// E-03: Cleanly close all open sources on app exit so working copies are removed
    /// and `sessions.jsonl` records close + SHA-256 verification.
    pub fn close_all_sources_on_exit(&mut self) {
        if self.sources_closed_on_exit {
            return;
        }
        self.sources_closed_on_exit = true;
        self.log_cancel.store(true, Ordering::Relaxed);
        self.sql_cancel.store(true, Ordering::Relaxed);
        if let Some(svc) = self.service.as_ref() {
            if let Some(sid) = self.active_search_id.take() {
                let _ = svc.cancel_search(&sid);
            }
            let exit_budget = Duration::from_millis(1200);
            let started = Instant::now();
            for src in self.sources.drain(..) {
                // N-07(B) / N-19: fast process-exit close with bounded drain budget,
                // removes working copy/lease, and skips synchronous full original re-hash.
                let remaining = exit_budget.saturating_sub(started.elapsed());
                let drain = remaining.min(Duration::from_millis(400));
                let _ = svc.close_source_without_rehash(&src.id, drain);
            }
        }
    }

    /// E-11 / N-24: Decode wallpaper asynchronously off the UI thread with size limits,
    /// generation cancellation, and optional Gaussian blur (keeping previous frame visible).
    pub fn sync_wallpaper_async(&mut self, ctx: &egui::Context) {
        let blur_q = (self.theme.wallpaper_blur.clamp(0.0, 10.0) * 10.0).round() as u32;
        let key = if self.theme.wallpaper_disabled {
            "__disabled__".to_string()
        } else if !self.theme.wallpaper_path.is_empty() {
            format!("{}|blur={blur_q}", self.theme.wallpaper_path)
        } else {
            format!("__auto__|blur={blur_q}")
        };
        if key == self.wallpaper_loaded_key {
            return;
        }
        self.wallpaper_loaded_key = key.clone();
        let gen = self.wallpaper_gen.fetch_add(1, Ordering::Relaxed) + 1;
        if self.theme.wallpaper_disabled {
            self.wallpaper_tex = None;
            return;
        }
        let path = if !self.theme.wallpaper_path.is_empty() {
            Some(PathBuf::from(&self.theme.wallpaper_path))
        } else {
            probe_default_wallpaper()
        };
        let Some(p) = path else {
            self.wallpaper_tex = None;
            return;
        };
        let blur_sigma = self.theme.wallpaper_blur.clamp(0.0, 10.0);
        let gen_ref = Arc::clone(&self.wallpaper_gen);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            if gen_ref.load(Ordering::Relaxed) != gen {
                return;
            }
            let result =
                run_guarded_bg(|| Ok(decode_wallpaper_image(&p, blur_sigma))).unwrap_or_else(Err);
            if gen_ref.load(Ordering::Relaxed) != gen {
                return;
            }
            let _ = tx.send(BgResult::WallpaperLoaded { key, result });
            ctx.request_repaint();
        });
    }

    /// N-11 item 8: Clear the cached wallpaper key so a failed or re-selected
    /// path (or default `__auto__` probe) can be retried explicitly.
    pub fn force_reload_wallpaper(&mut self, ctx: &egui::Context) {
        self.wallpaper_loaded_key.clear();
        self.wallpaper_tex = None;
        self.sync_wallpaper_async(ctx);
    }

    pub fn active_source(&self) -> Option<&SourceInfo> {
        let id = self.active_source_id.as_ref()?;
        self.sources.iter().find(|s| &s.id == id)
    }

    pub fn active_coredata_entities(&self) -> Option<&HashMap<i64, String>> {
        let id = self.active_source_id.as_ref()?;
        self.coredata_entities.get(&id.0)
    }

    /// A-13 & E-06: Default hex target falls back to active SourceMain; never exposes a target
    /// belonging to a different source.
    pub fn effective_hex_target(&self) -> Option<RawTarget> {
        let active_id = self.active_source_id.as_ref()?;
        if let Some(ref t) = self.hex_target {
            let belongs = match t {
                RawTarget::SourceMain(sid) | RawTarget::SourceWal(sid) => sid == active_id,
                RawTarget::Blob(bid) => {
                    bid.0.starts_with(&format!("{}::", active_id.0)) || !bid.0.contains("::")
                }
            };
            if belongs {
                return Some(t.clone());
            }
        }
        Some(RawTarget::SourceMain(active_id.clone()))
    }

    pub fn set_toast(&mut self, is_error: bool, message: impl Into<String>) {
        self.toast = Some(Toast {
            is_error,
            message: message.into(),
        });
    }

    // ---- Unified Invalidation Helpers (E-04 / E-05 / E-06 / E-09) ----

    pub fn invalidate_row_state(&mut self) {
        self.tombstone_req_id += 1;
        self.tombstone_loading = false;
        self.tombstone_view = None;
        self.blob_decode_req_id += 1;
        self.blob_decode_loading = false;
        self.blob_decode_target = None;
        self.blob_decode_nodes.clear();
        self.cached_ts_row_key = None;
        self.cached_row_timestamps.clear();
        self.expanded_text_fields.clear();
        self.cached_inspector_text.clear();
    }

    pub fn invalidate_hex_target_state(&mut self) {
        self.hex_req_id += 1;
        self.hex_loading = false;
        self.hex_bytes.clear();
        self.hex_total_size = 0;
        self.strings_req_id += 1;
        self.strings_loading = false;
        self.strings_scan_offset = None;
        self.extracted_strings.clear();
        self.extracted_strings_lower.clear();
    }

    /// N-11 item 2: Invalidate any in-flight/displayed filter validation the
    /// moment the filter text changes, then restart the debounce window.
    pub fn mark_filter_input_changed(&mut self) {
        self.filter_validate_req_id += 1;
        self.filter_validation = None;
        if self.filter_input.trim().is_empty() {
            self.filter_dirty_since = None;
        } else {
            self.filter_dirty_since = Some(Instant::now());
        }
    }

    pub fn cancel_and_reset_byte_search(&mut self) {
        if let (Some(svc), Some(sid)) = (self.service.as_ref(), self.active_search_id.take()) {
            let _ = svc.cancel_search(&sid);
        }
        self.search_req_id += 1;
        self.active_search_target = None;
        self.search_status = None;
        self.search_hits.clear();
        self.search_loaded_pages.clear();
        self.search_page = 0;
        self.search_has_more = false;
        self.search_poll_inflight = false;
        self.search_next_poll_at = None;
    }

    pub fn invalidate_dataset_state(&mut self) {
        self.table_req_id += 1;
        self.table_loading = false;
        self.bound_query = None;
        self.active_schema = None;
        self.rows_page = None;
        self.cursor_stack.clear();
        self.current_cursor = None;
        self.filter_validate_req_id += 1;
        self.filter_dirty_since = None;
        self.filter_validation = None;
        self.selected_row_idx = None;
        self.selected_cell = None;
        self.tree_req_id += 1;
        self.tree_loading = false;
        self.tree_root = None;
        self.row_locate_req_id += 1;
        self.invalidate_row_state();
    }

    pub fn invalidate_source_state(&mut self) {
        self.log_cancel.store(true, Ordering::Relaxed);
        self.log_cancel = Arc::new(AtomicBool::new(false));
        self.sql_cancel.store(true, Ordering::Relaxed);
        self.sql_cancel = Arc::new(AtomicBool::new(false));
        self.cancel_and_reset_byte_search();

        self.datasets.clear();
        self.active_dataset_id = None;
        self.filter_input.clear();
        self.applied_filter.clear();
        self.sort_specs.clear();
        self.invalidate_dataset_state();

        self.hex_target = None;
        self.hex_offset = 0;
        self.hex_offset_input = "0x0".to_string();
        self.hex_bytes.clear();
        self.hex_total_size = 0;
        self.hex_highlights = None;
        self.invalidate_hex_target_state();

        self.log_req_id += 1;
        self.log_loading = false;
        self.log_result = None;
        self.log_window_req_id += 1;
        self.log_window.clear();

        self.pages_req_id += 1;
        self.pages_loading = false;
        self.pages_start = 1;
        self.pages_list.clear();
        self.selected_page_no = None;
        self.page_detail_req_id += 1;
        self.page_detail_loading = false;
        self.page_detail = None;

        self.recovery_req_id += 1;
        self.recovering = false;
        self.recovery_report = None;
        self.recovery_applied_query.clear();
        self.invalidate_diff_state();

        self.sql_req_id += 1;
        self.sql_loading = false;
        self.sql_result = None;
        self.diff_left_dataset.clear();
        self.diff_right_dataset.clear();
        self.diff_key_col = "rowid".to_string();
        self.invalidate_diff_state();
    }

    /// K-04: Clear all pending/displayed diff results and bump `diff_req_id`.
    pub fn invalidate_diff_state(&mut self) {
        self.diff_req_id += 1;
        self.diff_loading = false;
        self.diff_table_entries.clear();
        self.diff_table_warnings = (0, 0, 0);
        self.diff_table_params = None;
        self.diff_table_has_more = (false, false);
        self.diff_selected_rec_idx = None;
        self.diff_selected_rec_identity = None;
        self.diff_record_live.clear();
        self.diff_record_error = None;
    }

    /// DS-04: Update two-table diff parameters and immediately invalidate any
    /// displayed/in-flight result when left/right table or key column changes.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn update_diff_table_params(
        &mut self,
        left_dataset: String,
        right_dataset: String,
        key_col: String,
    ) {
        if self.diff_left_dataset == left_dataset
            && self.diff_right_dataset == right_dataset
            && self.diff_key_col == key_col
        {
            return;
        }
        self.diff_left_dataset = left_dataset;
        self.diff_right_dataset = right_dataset;
        self.diff_key_col = key_col;
        self.invalidate_diff_state();
    }

    /// K-12: Single centralized modal transition that always runs ByteSearch
    /// cancellation cleanup and clears resize drags when switching or closing.
    pub fn switch_modal(&mut self, ctx: &egui::Context, next: Option<ModalKind>) {
        let prev = self.active_modal;
        if prev == Some(ModalKind::ByteSearch) && next != Some(ModalKind::ByteSearch) {
            self.cancel_and_reset_byte_search();
        }
        if prev != next {
            self.modal_resize_drag = None;
        }
        self.active_modal = next;
        match next {
            Some(ModalKind::PageExplorer) if prev != next => self.load_pages(ctx, 1),
            Some(ModalKind::Plugin) if prev != next && self.plugins.is_empty() => {
                self.discover_plugins(ctx)
            }
            Some(ModalKind::SessionLog) if prev != next => self.load_session_log(ctx),
            Some(ModalKind::CommandPalette) if prev != next => self.palette_query.clear(),
            _ => {}
        }
    }

    /// DS-07 / GLM-03 / GLM-42: Bump decode request id and drop all BLOB decode state.
    pub fn invalidate_blob_decode_all(&mut self) {
        self.blob_decode_req_id += 1;
        self.blob_decode_loading = false;
        self.blob_decode_target = None;
        self.blob_decode_nodes.clear();
    }

    /// Clear only the decoded nodes (keeps decode target so user can re-decode with
    /// another descriptor message type).
    pub fn invalidate_blob_decode_result(&mut self) {
        self.blob_decode_req_id += 1;
        self.blob_decode_loading = false;
        self.blob_decode_nodes.clear();
    }

    /// DS-07: Switching the selected protobuf message type clears old typed nodes
    /// and bumps `blob_decode_req_id` so in-flight old-message responses are dropped.
    pub fn set_pb_descriptor_message(&mut self, msg: String) {
        if self.pb_descriptor_selected_msg == msg {
            return;
        }
        self.pb_descriptor_selected_msg = msg;
        self.invalidate_blob_decode_result();
    }

    pub fn clear_pb_descriptor(&mut self) {
        self.pb_descriptor_gen += 1;
        self.pb_descriptor_loading = false;
        self.pb_descriptor_path.clear();
        self.pb_descriptor_messages.clear();
        self.pb_descriptor_selected_msg.clear();
        self.invalidate_blob_decode_all();
    }

    pub fn load_timeline_file_async(&mut self, ctx: &egui::Context, path: PathBuf) {
        self.timeline_load_req_id += 1;
        let req_id = self.timeline_load_req_id;
        self.timeline_loading = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                crate::timeline::read_timeline_file_bounded(&path)
                    .and_then(|raw| crate::timeline::parse_timeline_text_with_truncation(&raw))
            });
            let _ = tx.send(BgResult::TimelineFileLoaded { req_id, result });
            ctx.request_repaint();
        });
    }

    /// DS-11/GLM-06/07/38: Parse plugin timeline JSON off the UI thread and reply
    /// through `TimelineFileLoaded` bound to `timeline_load_req_id`.
    pub fn import_plugin_timeline_async(&mut self, ctx: &egui::Context) {
        self.timeline_load_req_id += 1;
        let req_id = self.timeline_load_req_id;
        self.timeline_loading = true;
        let raw = self.plugin_output.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                if raw.len() as u64 > crate::timeline::MAX_TIMELINE_FILE_BYTES {
                    return Err(format!(
                        "插件时间线结果超过 {} MiB 安全上限，已拒绝解析",
                        crate::timeline::MAX_TIMELINE_FILE_BYTES / (1024 * 1024)
                    ));
                }
                let val: serde_json::Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("当前插件输出不是有效 JSON: {e}"))?;
                crate::timeline::parse_timeline_events_with_truncation(&val)
            });
            let _ = tx.send(BgResult::TimelineFileLoaded { req_id, result });
            ctx.request_repaint();
        });
    }

    /// DS-10 / GLM-37: Apply a timeline result and invalidate the derived cache.
    pub fn apply_timeline_result(&mut self, parsed: crate::timeline::TimelineParseResult) {
        let count = parsed.events.len();
        let truncated = parsed.truncated;
        self.timeline_events = parsed.events;
        self.timeline_events_version = self.timeline_events_version.wrapping_add(1);
        self.timeline_export_shared = None;
        self.timeline_truncated = truncated;
        self.timeline_day_filter = None;
        self.timeline_source_filter.clear();
        self.timeline_category_filter.clear();
        self.timeline_range_start = 0;
        self.timeline_range_end = usize::MAX;
        self.timeline_loading = false;
        if truncated {
            self.set_toast(
                false,
                format!("已载入前 {count} 条时间线事件（已达 50,000 条上限，后续事件已截断）"),
            );
        } else {
            self.set_toast(false, format!("已载入 {count} 条时间线事件"));
        }
    }

    /// DS-10 / GLM-37: Clear timeline events and invalidate pending async loads.
    pub fn clear_timeline(&mut self) {
        self.timeline_load_req_id += 1;
        self.timeline_loading = false;
        self.timeline_events.clear();
        self.timeline_events_version = self.timeline_events_version.wrapping_add(1);
        self.timeline_export_shared = None;
        self.timeline_truncated = false;
        self.timeline_day_filter = None;
        self.timeline_source_filter.clear();
        self.timeline_category_filter.clear();
        self.timeline_query.clear();
        self.timeline_range_start = 0;
        self.timeline_range_end = usize::MAX;
    }

    /// DS-11 / GLM-38/39: Refresh cached buckets/sources/categories only when the
    /// event list fingerprint (version + allocation + length) changes.
    pub fn sync_timeline_cache(&mut self) {
        let version = self.timeline_events_version;
        let ptr = self.timeline_events.as_ptr() as usize;
        let len = self.timeline_events.len();
        if self.timeline_derived_cache.is_current(version, ptr, len) {
            return;
        }
        // Direct assignment from legacy UI paths (e.g. plugin modal) does not bump
        // version; reset stale truncation flag when such an external swap is seen.
        if self.timeline_derived_cache.version == version {
            self.timeline_truncated = false;
        }
        {
            let (cache, events) = (&mut self.timeline_derived_cache, &self.timeline_events);
            cache.rebuild(events, version, ptr);
        }
        self.timeline_export_shared = Some(Arc::new(self.timeline_events.clone()));
    }

    /// Return a shared immutable event snapshot so export threads never deep-clone
    /// timeline events on the UI thread (GLM-39).
    pub fn timeline_events_shared(&mut self) -> Arc<Vec<crate::timeline::TimelineEvent>> {
        self.sync_timeline_cache();
        if let Some(shared) = self.timeline_export_shared.as_ref() {
            return Arc::clone(shared);
        }
        let shared = Arc::new(self.timeline_events.clone());
        self.timeline_export_shared = Some(Arc::clone(&shared));
        shared
    }

    pub fn export_timeline_guarded_async(
        &mut self,
        ctx: &egui::Context,
        path: PathBuf,
        events: Arc<Vec<crate::timeline::TimelineEvent>>,
        indices: Vec<usize>,
        as_csv: bool,
        kind: &'static str,
    ) {
        let Some(service) = self.service_arc() else {
            self.set_toast(true, "核心服务未初始化，无法执行受保护导出");
            return;
        };
        let count = indices.len();
        let path_str = path.display().to_string();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                let refs: Vec<&crate::timeline::TimelineEvent> =
                    indices.iter().filter_map(|&idx| events.get(idx)).collect();
                let payload = if as_csv {
                    crate::timeline::format_timeline_csv(&refs)
                } else {
                    crate::timeline::format_timeline_jsonl(&refs)
                };
                service
                    .export_guarded_text(&path, payload.as_bytes(), kind)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::TimelineExported {
                count,
                path: path_str,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn open_path(&mut self, ctx: &egui::Context, path: String) {
        let Some(service) = self.service_arc() else {
            return;
        };
        self.opening_source = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let mode = if self.zero_copy_mode {
            OpenMode::ZeroCopyImmutable
        } else {
            OpenMode::WorkingCopy { copy_dir: None }
        };
        let auto_link = self.auto_link_companions;
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .open_with_options(&path, mode, auto_link)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::OpenedSource { result });
            ctx.request_repaint();
        });
    }

    pub fn open_sqlcipher_path(
        &mut self,
        ctx: &egui::Context,
        path: String,
        params: SqlCipherParams,
    ) {
        let Some(service) = self.service_arc() else {
            return;
        };
        self.opening_source = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let mode = if self.zero_copy_mode {
            OpenMode::ZeroCopyImmutable
        } else {
            OpenMode::WorkingCopy { copy_dir: None }
        };
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .open_sqlcipher(&path, mode, params)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::OpenedSource { result });
            ctx.request_repaint();
        });
    }

    pub fn select_source(&mut self, ctx: &egui::Context, source_id: SourceId) {
        let Some(service) = self.service_arc() else {
            return;
        };
        let same_source = self.active_source_id.as_ref() == Some(&source_id);
        let preserved_dataset = if same_source {
            self.active_dataset_id.clone()
        } else {
            None
        };
        self.active_source_id = Some(source_id.clone());
        self.invalidate_source_state();
        self.active_dataset_id = preserved_dataset;
        self.source_meta_req_id += 1;
        let req_id = self.source_meta_req_id;

        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let fetched = catch_bg(|| {
                let datasets = service.list_datasets(&source_id).map_err(|e| e.to_string());
                let hash = service.hash_status(&source_id).ok();
                // Auto-load CoreData Z_PRIMARYKEY mapping (Z_ENT -> Z<NAME>) if present!
                let mut coredata_entities = HashMap::new();
                if let Ok(res) = service.execute_sql(
                    &source_id,
                    "SELECT Z_ENT, Z_NAME FROM Z_PRIMARYKEY WHERE Z_ENT IS NOT NULL AND Z_NAME IS NOT NULL",
                    512,
                ) {
                    for row in res.rows {
                        if let (Some(CellValue::Int(ent)), Some(CellValue::Text(name))) =
                            (row.values.first(), row.values.get(1))
                        {
                            coredata_entities.insert(*ent, format!("Z{}", name.to_uppercase()));
                        }
                    }
                }
                (datasets, hash, coredata_entities)
            });
            let (datasets, hash, coredata_entities) =
                fetched.unwrap_or_else(|e| (Err(e.clone()), None, HashMap::new()));
            let _ = tx.send(BgResult::LoadedSourceMeta {
                req_id,
                source_id,
                datasets,
                hash,
                coredata_entities,
            });
            ctx.request_repaint();
        });
    }

    /// E-01: Async non-blocking close_source so large evidence verification never freezes UI.
    pub fn close_source_async(&mut self, ctx: &egui::Context, source_id: SourceId) {
        let Some(service) = self.service_arc() else {
            return;
        };
        if self.active_source_id.as_ref() == Some(&source_id) {
            self.log_cancel.store(true, Ordering::Relaxed);
            self.sql_cancel.store(true, Ordering::Relaxed);
            self.cancel_and_reset_byte_search();
        }
        self.closing_source = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .close_with_report(&source_id)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::ClosedSource { source_id, result });
            ctx.request_repaint();
        });
    }

    /// E-01: Async non-blocking set_view_mode.
    pub fn set_view_mode_async(
        &mut self,
        ctx: &egui::Context,
        source_id: SourceId,
        mode: ViewMode,
    ) {
        let Some(service) = self.service_arc() else {
            return;
        };
        self.switching_view_mode = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .set_view_mode(&source_id, mode)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::ViewModeChanged { source_id, result });
            ctx.request_repaint();
        });
    }

    /// E-01: Debounced async filter validation (200ms).
    pub fn poll_debounced_filter_validation(&mut self, ctx: &egui::Context) {
        let Some(dirty_at) = self.filter_dirty_since else {
            return;
        };
        if dirty_at.elapsed() < Duration::from_millis(200) {
            ctx.request_repaint_after(Duration::from_millis(80));
            return;
        }
        self.filter_dirty_since = None;
        let (Some(service), Some(source_id), Some(dataset_id)) = (
            self.service_arc(),
            self.active_source_id.clone(),
            self.active_dataset_id.clone(),
        ) else {
            return;
        };
        let expr = self.filter_input.trim().to_string();
        if expr.is_empty() {
            self.filter_validation = None;
            return;
        }
        self.filter_validate_req_id += 1;
        let req_id = self.filter_validate_req_id;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result =
                run_guarded_bg(|| Ok(service.validate_filter(&expr, &source_id, &dataset_id).ok()))
                    .unwrap_or(None);
            let _ = tx.send(BgResult::FilterValidated {
                req_id,
                source_id,
                dataset_id,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn select_dataset(&mut self, ctx: &egui::Context, dataset_id: DatasetId) {
        self.active_dataset_id = Some(dataset_id);
        self.filter_input.clear();
        self.applied_filter.clear();
        self.sort_specs.clear();
        // E-04: Clear old schema/rows/bound_query immediately so stale table is never shown or exported.
        self.invalidate_dataset_state();
        self.load_table_page(ctx, None);
    }

    pub fn load_table_page(&mut self, ctx: &egui::Context, cursor: Option<String>) {
        let (Some(service), Some(source_id), Some(dataset_id)) = (
            self.service_arc(),
            self.active_source_id.clone(),
            self.active_dataset_id.clone(),
        ) else {
            return;
        };
        self.table_req_id += 1;
        let req_id = self.table_req_id;
        self.table_loading = true;
        // E-04: Invalidate bound_query & rows_page while loading so Export cannot use a stale query_id.
        self.bound_query = None;
        self.rows_page = None;
        self.current_cursor = cursor.clone();
        self.selected_row_idx = None;
        self.selected_cell = None;
        self.invalidate_row_state();

        let filter = if self.applied_filter.trim().is_empty() {
            None
        } else {
            Some(self.applied_filter.trim().to_string())
        };
        let sort = self.sort_specs.clone();
        let limit = self.page_limit;
        let tz_offset_secs = self.tz_offset_secs;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let output = catch_bg(|| {
                let schema = service
                    .schema(&source_id, &dataset_id)
                    .map_err(|e| e.to_string());
                let qres = service.query(QueryRequest {
                    source_id: source_id.clone(),
                    dataset_id: dataset_id.clone(),
                    filter,
                    sort,
                    page_size: Some(limit),
                    tz_offset_secs: Some(tz_offset_secs),
                });
                let (query_id, page) = match qres {
                    Ok(qid) => {
                        let p = service
                            .fetch(&qid, cursor, limit)
                            .map_err(|e| e.to_string());
                        (Some(qid), p)
                    }
                    Err(e) => (None, Err(e.to_string())),
                };
                (schema, query_id, page)
            });
            let (schema, query_id, page) =
                output.unwrap_or_else(|e| (Err(e.clone()), None, Err(e)));
            let _ = tx.send(BgResult::LoadedTable {
                req_id,
                source_id,
                dataset_id,
                schema,
                query_id,
                page,
            });
            ctx.request_repaint();
        });
    }

    pub fn load_tree(&mut self, ctx: &egui::Context) {
        let (Some(service), Some(source_id), Some(dataset_id)) = (
            self.service_arc(),
            self.active_source_id.clone(),
            self.active_dataset_id.clone(),
        ) else {
            return;
        };
        self.tree_req_id += 1;
        let req_id = self.tree_req_id;
        self.tree_loading = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let tree = run_guarded_bg(|| {
                service
                    .get_tree(&source_id, &dataset_id)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::LoadedTree {
                req_id,
                source_id,
                dataset_id,
                tree,
            });
            ctx.request_repaint();
        });
    }

    pub fn jump_to_hex(
        &mut self,
        ctx: &egui::Context,
        target: RawTarget,
        offset: u64,
        highlights: Option<Vec<ByteSpan>>,
    ) {
        let target_changed = self.hex_target.as_ref() != Some(&target);
        self.hex_target = Some(target.clone());
        self.hex_offset = offset;
        self.hex_offset_input = format!("0x{offset:x}");
        // A-16: Always bind highlights to target or clear them unconditionally.
        self.hex_highlights = highlights.filter(|h| !h.is_empty()).map(|h| (target, h));
        if target_changed {
            // E-05: Switching Hex target invalidates any in-flight string extraction cleanly.
            self.invalidate_hex_target_state();
        }
        self.center_tab = CenterTab::Hex;
        self.load_hex(ctx);
    }

    pub fn load_hex(&mut self, ctx: &egui::Context) {
        // DS-16 / GLM-04: Never keep old bytes visible while a new offset/target loads.
        self.hex_bytes.clear();
        let (Some(service), Some(target)) = (self.service_arc(), self.effective_hex_target())
        else {
            return;
        };
        self.hex_req_id += 1;
        let req_id = self.hex_req_id;
        self.hex_loading = true;
        let offset = self.hex_offset;
        let len = self.hex_page_size;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let total_size =
                run_guarded_bg(|| Ok(service.raw_size(&target).unwrap_or(0))).unwrap_or(0);
            let bytes = run_guarded_bg(|| {
                service
                    .raw_read(&target, offset, len)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::LoadedHex {
                req_id,
                target,
                offset,
                total_size,
                bytes,
            });
            ctx.request_repaint();
        });
    }

    pub fn extract_strings(&mut self, ctx: &egui::Context) {
        let (Some(service), Some(target)) = (self.service_arc(), self.effective_hex_target())
        else {
            return;
        };
        self.strings_req_id += 1;
        let req_id = self.strings_req_id;
        self.strings_loading = true;
        // N-11 item 9: clear stale strings and scan from the current Hex offset.
        self.extracted_strings.clear();
        self.extracted_strings_lower.clear();
        let start_offset = self.hex_offset;
        self.strings_scan_offset = Some(start_offset);
        let encoding = self.strings_encoding.clone();
        let min_len = self.strings_min_len as u32;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .extract_strings(
                        &target,
                        &encoding,
                        min_len,
                        1000,
                        start_offset,
                        STRING_SCAN_MAX_BYTES,
                    )
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::ExtractedStrings {
                req_id,
                target,
                result,
            });
            ctx.request_repaint();
        });
    }

    /// E-08: Real backend cancellation via `search_log_with_cancel`, clears stale results.
    pub fn run_log_search(&mut self, ctx: &egui::Context) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        if self.log_query.trim().is_empty() {
            return;
        }
        self.log_cancel.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.log_cancel = Arc::clone(&cancel);
        self.log_req_id += 1;
        let req_id = self.log_req_id;
        self.log_loading = true;
        self.log_result = None;
        self.log_window.clear();

        let query = self.log_query.clone();
        let is_regex = self.log_regex;
        let ignore_case = self.log_ignore_case;
        let strip_ansi = self.log_strip_ansi;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .search_log_with_cancel(
                        &source_id,
                        &query,
                        is_regex,
                        ignore_case,
                        strip_ansi,
                        500,
                        Some(&cancel),
                    )
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::LogSearched {
                req_id,
                source_id,
                result,
            });
            ctx.request_repaint();
        });
    }

    /// E-08: True before + after context via `read_log_context`.
    pub fn load_log_window(&mut self, ctx: &egui::Context, byte_offset: u64, line_no: u64) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        self.log_window_req_id += 1;
        let req_id = self.log_window_req_id;
        let strip_ansi = self.log_strip_ansi;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .read_log_context(&source_id, byte_offset, line_no, 15, 25, strip_ansi)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::LogWindowLoaded {
                req_id,
                source_id,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn decode_blob_target(&mut self, ctx: &egui::Context, target: RawTarget) {
        let Some(service) = self.service_arc() else {
            return;
        };
        self.blob_decode_req_id += 1;
        let req_id = self.blob_decode_req_id;
        self.blob_decode_loading = true;
        // N-11 item 3: never show old BLOB decode nodes while the new target loads.
        self.blob_decode_nodes.clear();
        self.blob_decode_target = Some(target.clone());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result =
                run_guarded_bg(|| service.decode_blob(&target, 5).map_err(|e| e.to_string()));
            let _ = tx.send(BgResult::BlobDecoded {
                req_id,
                descriptor_gen: None,
                msg_name: None,
                target,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn load_pb_descriptor(&mut self, ctx: &egui::Context, path: String) {
        // K-05 / K-06 / DS-07: clear old schema and decode state immediately,
        // even before checking service availability.
        self.pb_descriptor_gen += 1;
        let gen = self.pb_descriptor_gen;
        self.pb_descriptor_loading = false;
        self.pb_descriptor_path.clear();
        self.pb_descriptor_messages.clear();
        self.pb_descriptor_selected_msg.clear();
        self.invalidate_blob_decode_all();
        let Some(service) = self.service_arc() else {
            self.set_toast(true, "核心服务未初始化，无法加载描述符");
            return;
        };
        self.pb_descriptor_loading = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let path_clone = path.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .list_protobuf_descriptor_messages(std::path::Path::new(&path_clone))
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::PbDescriptorLoaded { gen, path, result });
            ctx.request_repaint();
        });
    }

    pub fn decode_blob_target_with_descriptor(&mut self, ctx: &egui::Context, target: RawTarget) {
        let Some(service) = self.service_arc() else {
            return;
        };
        if self.pb_descriptor_path.trim().is_empty()
            || self.pb_descriptor_selected_msg.trim().is_empty()
        {
            self.set_toast(true, "请先选择 .binpb 描述符文件及目标消息类型");
            return;
        }
        let desc_path = PathBuf::from(&self.pb_descriptor_path);
        let msg_name = self.pb_descriptor_selected_msg.clone();
        let descriptor_gen = Some(self.pb_descriptor_gen);
        self.blob_decode_req_id += 1;
        let req_id = self.blob_decode_req_id;
        self.blob_decode_loading = true;
        self.blob_decode_nodes.clear();
        self.blob_decode_target = Some(target.clone());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let msg_name_sent = Some(msg_name.clone());
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .decode_blob_with_descriptor(&target, &desc_path, &msg_name)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::BlobDecoded {
                req_id,
                descriptor_gen,
                msg_name: msg_name_sent,
                target,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn run_table_diff(&mut self, ctx: &egui::Context) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        let left_dataset = self.diff_left_dataset.clone();
        let right_dataset = self.diff_right_dataset.clone();
        let key_col = self.diff_key_col.trim().to_string();
        let left_id = DatasetId::new(left_dataset.clone());
        let right_id = DatasetId::new(right_dataset.clone());
        let params = crate::diff_view::DiffTableParams {
            left_dataset,
            right_dataset,
            key_col: key_col.clone(),
        };
        let tz_offset = self.tz_offset_secs;
        self.diff_req_id += 1;
        let req_id = self.diff_req_id;
        self.diff_loading = true;
        // DS-04 / GLM-40: never show stale results while a new comparison runs.
        self.diff_table_entries.clear();
        self.diff_table_warnings = (0, 0, 0);
        self.diff_table_has_more = (false, false);
        self.diff_table_params = Some(params.clone());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let fetched = run_guarded_bg(|| {
                let ls = service
                    .schema(&source_id, &left_id)
                    .map_err(|e| format!("读取左表结构失败: {e}"))?;
                let rs = service
                    .schema(&source_id, &right_id)
                    .map_err(|e| format!("读取右表结构失败: {e}"))?;
                let lqid = service
                    .query(QueryRequest {
                        source_id: source_id.clone(),
                        dataset_id: left_id,
                        filter: None,
                        sort: vec![],
                        page_size: Some(500),
                        tz_offset_secs: Some(tz_offset),
                    })
                    .map_err(|e| format!("创建左表查询失败: {e}"))?;
                let lp = service.fetch(&lqid, None, 500);
                let _ = service.cancel_query(&lqid);
                let lp = lp.map_err(|e| format!("读取左表数据失败: {e}"))?;

                let rqid = service
                    .query(QueryRequest {
                        source_id: source_id.clone(),
                        dataset_id: right_id,
                        filter: None,
                        sort: vec![],
                        page_size: Some(500),
                        tz_offset_secs: Some(tz_offset),
                    })
                    .map_err(|e| format!("创建右表查询失败: {e}"))?;
                let rp = service.fetch(&rqid, None, 500);
                let _ = service.cancel_query(&rqid);
                let rp = rp.map_err(|e| format!("读取右表数据失败: {e}"))?;

                let report = crate::diff_view::compute_table_diff_report(
                    &ls, &lp.rows, &rs, &rp.rows, &key_col,
                );
                Ok((report, lp.has_more, rp.has_more))
            });
            let (left_has_more, right_has_more, result) = match fetched {
                Ok((report, lmore, rmore)) => (lmore, rmore, Ok(report)),
                Err(e) => (false, false, Err(e)),
            };
            let _ = tx.send(BgResult::TableDiffLoaded {
                req_id,
                source_id,
                params,
                left_has_more,
                right_has_more,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn load_record_diff_live(&mut self, ctx: &egui::Context, rec: &RecoveredRecord) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        let identity = crate::diff_view::RecoveryRecordIdentity::from_record(rec);
        self.diff_selected_rec_identity = Some(identity.clone());
        let Some(table_name) = rec.table_name.clone() else {
            self.diff_req_id += 1;
            self.diff_loading = false;
            self.diff_record_live.clear();
            self.diff_record_error =
                Some("该恢复记录未解析出所属表名，无法匹配主库现存行".to_string());
            return;
        };
        if rec.rowid < 0 {
            self.diff_req_id += 1;
            self.diff_loading = false;
            self.diff_record_live.clear();
            self.diff_record_error =
                Some("该恢复记录 rowid 已被覆盖，无法按 rowid 匹配现存行".to_string());
            return;
        }
        let rowid = rec.rowid;
        let tz_offset = self.tz_offset_secs;
        self.diff_req_id += 1;
        let req_id = self.diff_req_id;
        self.diff_loading = true;
        self.diff_record_live.clear();
        self.diff_record_error = None;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                let ds = DatasetId::new(table_name);
                let schema = service
                    .schema(&source_id, &ds)
                    .map_err(|e| format!("读取表结构失败: {e}"))?;
                let qid = service
                    .query(QueryRequest {
                        source_id: source_id.clone(),
                        dataset_id: ds,
                        filter: Some(format!("rowid == {rowid}")),
                        sort: vec![],
                        page_size: Some(1),
                        tz_offset_secs: Some(tz_offset),
                    })
                    .map_err(|e| format!("创建现存行查询失败: {e}"))?;
                let page = service.fetch(&qid, None, 1);
                let _ = service.cancel_query(&qid);
                let page = page.map_err(|e| format!("查询现存行失败: {e}"))?;
                if let Some(row) = page.rows.first() {
                    let pairs = schema
                        .fields
                        .iter()
                        .enumerate()
                        .map(|(i, f)| {
                            let val = row
                                .values
                                .get(i)
                                .map(crate::diff_view::DiffValue::from_cell)
                                .unwrap_or(crate::diff_view::DiffValue::Null);
                            (f.name.clone(), val)
                        })
                        .collect();
                    Ok(pairs)
                } else {
                    Ok(Vec::new())
                }
            });
            let _ = tx.send(BgResult::RecordDiffLiveLoaded {
                req_id,
                source_id,
                identity,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn locate_selected_row(&mut self, ctx: &egui::Context, rowid: i64) {
        let (Some(service), Some(source_id), Some(dataset_id)) = (
            self.service_arc(),
            self.active_source_id.clone(),
            self.active_dataset_id.clone(),
        ) else {
            return;
        };
        self.row_locate_req_id += 1;
        let req_id = self.row_locate_req_id;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let dataset_for_send = dataset_id.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .locate_row(&source_id, dataset_for_send.as_str(), rowid)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::RowLocated {
                req_id,
                source_id,
                dataset_id: dataset_for_send,
                result,
            });
            ctx.request_repaint();
        });
    }

    pub fn load_pages(&mut self, ctx: &egui::Context, start_page: u32) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        let start = start_page.max(1);
        self.pages_start = start;
        self.pages_req_id += 1;
        let req_id = self.pages_req_id;
        self.pages_loading = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let pages = run_guarded_bg(|| {
                service
                    .list_pages(&source_id, start, 512)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::PagesLoaded {
                req_id,
                source_id,
                start_page: start,
                pages,
            });
            ctx.request_repaint();
        });
    }

    pub fn load_page_detail(&mut self, ctx: &egui::Context, page_no: u32) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        self.selected_page_no = Some(page_no);
        self.page_detail_req_id += 1;
        let req_id = self.page_detail_req_id;
        self.page_detail_loading = true;
        // N-11 item 3: clear stale page detail while the requested page loads.
        self.page_detail = None;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let page = run_guarded_bg(|| {
                service
                    .read_page(&source_id, page_no)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::PageDetailLoaded {
                req_id,
                source_id,
                page,
            });
            ctx.request_repaint();
        });
    }

    pub fn run_recovery(&mut self, ctx: &egui::Context) {
        if self.recovering {
            return;
        }
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        self.recovery_req_id += 1;
        let req_id = self.recovery_req_id;
        self.recovering = true;
        let query = self.recovery_query.trim().to_string();
        let max_pages = self.recovery_max_pages;
        let max_results = self.recovery_max_results;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let q = if query.is_empty() {
                None
            } else {
                Some(query.as_str())
            };
            let result = run_guarded_bg(|| {
                service
                    .recover_deleted_report_filtered(&source_id, max_pages, max_results, q)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::RecoveryLoaded {
                req_id,
                source_id,
                query,
                result,
            });
            ctx.request_repaint();
        });
    }

    /// DS-21 / GLM-13: Cancel waiting for a recovery scan. The backend scan has no
    /// standalone cancel handle (it only observes source closing_cancel), so bumping
    /// `recovery_req_id` makes the UI ignore its eventual response immediately.
    pub fn cancel_recovery(&mut self) {
        if !self.recovering {
            return;
        }
        self.recovery_req_id += 1;
        self.recovering = false;
        self.set_toast(false, "已取消恢复扫描（后台结果将被忽略）");
    }

    /// E-09: Exact tombstone restore using `Z_PRIMARYKEY` + `ZTOMBSTONE*` token, plus live row lookup.
    pub fn run_tombstone_restore(&mut self, ctx: &egui::Context, tomb: &TombstoneContext) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        self.tombstone_req_id += 1;
        let req_id = self.tombstone_req_id;
        self.tombstone_loading = true;
        self.tombstone_view = None;
        let entity_id = tomb.entity_id;
        let entity_pk = tomb.entity_pk;
        let resolved_table = tomb.resolved_table.clone();
        let token = tomb.best_token.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| -> Result<TombstoneRestoreView, String> {
                let (resolved_table, live_row) = match service.lookup_tombstone_live_row(
                    &source_id,
                    entity_id,
                    entity_pk,
                    resolved_table.as_deref(),
                ) {
                    Ok((table, row)) => (table.or(resolved_table), row),
                    Err(_) => (resolved_table, None),
                };

                // N-05: Never send the tombstone token as a server-side text filter when
                // the target table and/or rowid is known; use targeted recovery instead.
                let plan =
                    plan_tombstone_recovery(token.clone(), resolved_table.clone(), Some(entity_pk));
                let used_token_filter = matches!(plan, TombstoneRecoveryPlan::Filtered { .. });
                let rep = match plan {
                    TombstoneRecoveryPlan::Targeted {
                        query,
                        target_table,
                        target_rowid,
                    } => service
                        .recover_deleted_report_targeted(
                            &source_id,
                            4096,
                            500,
                            query.as_deref(),
                            target_table.as_deref(),
                            target_rowid,
                        )
                        .map_err(|e| e.to_string())?,
                    TombstoneRecoveryPlan::Filtered { query } => service
                        .recover_deleted_report_filtered(&source_id, 4096, 500, query.as_deref())
                        .map_err(|e| e.to_string())?,
                };
                let mut view = partition_tombstone_records(
                    entity_id,
                    entity_pk,
                    resolved_table,
                    token,
                    live_row,
                    rep,
                );
                view.used_token_filter = used_token_filter;
                Ok(view)
            });
            let _ = tx.send(BgResult::TombstoneRestored {
                req_id,
                source_id,
                result,
            });
            ctx.request_repaint();
        });
    }

    /// E-02: Cancel any previous search cleanly before starting a new one.
    pub fn start_byte_search(&mut self, ctx: &egui::Context) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        let query = self.search_query.trim().to_string();
        if query.is_empty() {
            return;
        }
        self.cancel_and_reset_byte_search();

        let target = if self.search_target_kind == 1 {
            RawTarget::SourceWal(source_id.clone())
        } else {
            RawTarget::SourceMain(source_id.clone())
        };
        let mode = match self.search_mode_kind {
            0 => ByteSearchMode::Text {
                pattern: query,
                encodings: vec!["utf-8".into(), "utf-16le".into()],
                ascii_case_insensitive: self.search_ignore_case,
            },
            1 => ByteSearchMode::HexPattern { pattern: query },
            _ => ByteSearchMode::ByteRegex {
                pattern: query,
                max_match_len: 1024,
            },
        };
        let req_id = self.search_req_id;
        self.active_search_target = Some(target.clone());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .start_byte_search(&target, mode)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::ByteSearchStarted {
                req_id,
                source_id,
                target,
                result,
            });
            ctx.request_repaint();
        });
    }

    /// E-02: Single-flight throttled poll — never spawns more than 1 concurrent poll thread.
    pub fn poll_byte_search_if_due(&mut self, ctx: &egui::Context) {
        if self.search_poll_inflight {
            return;
        }
        let Some(due_at) = self.search_next_poll_at else {
            return;
        };
        if Instant::now() < due_at {
            ctx.request_repaint_after(due_at.saturating_duration_since(Instant::now()));
            return;
        }
        self.search_next_poll_at = None;
        self.poll_byte_search(ctx, self.search_page);
    }

    pub fn poll_byte_search(&mut self, ctx: &egui::Context, page: u32) {
        if self.search_poll_inflight {
            return;
        }
        let (Some(service), Some(source_id), Some(search_id)) = (
            self.service_arc(),
            self.active_source_id.clone(),
            self.active_search_id.clone(),
        ) else {
            return;
        };
        self.search_poll_inflight = true;
        let req_id = self.search_req_id;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let (status, hits) = catch_bg(|| {
                let status = service.search_status(&search_id).map_err(|e| e.to_string());
                let hits = if matches!(status, Ok(ref s) if s.hit_count > 0 || s.state != "running")
                {
                    Some(
                        service
                            .search_hits(&search_id, page, 100)
                            .map_err(|e| e.to_string()),
                    )
                } else {
                    None
                };
                (status, hits)
            })
            .unwrap_or_else(|e| (Err(e.clone()), None));
            let _ = tx.send(BgResult::ByteSearchPolled {
                req_id,
                source_id,
                search_id,
                page,
                status,
                hits,
            });
            ctx.request_repaint();
        });
    }

    pub fn execute_sql(&mut self, ctx: &egui::Context) {
        let (Some(service), Some(source_id)) = (self.service_arc(), self.active_source_id.clone())
        else {
            return;
        };
        if self.sql_input.trim().is_empty() {
            return;
        }
        self.sql_cancel.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.sql_cancel = Arc::clone(&cancel);
        self.sql_req_id += 1;
        let req_id = self.sql_req_id;
        self.sql_loading = true;
        let sql = self.sql_input.clone();
        let limit = self.sql_limit;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .execute_sql_with_cancel(&source_id, &sql, limit, Some(cancel))
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::SqlExecuted {
                req_id,
                source_id,
                result,
            });
            ctx.request_repaint();
        });
    }

    /// Active source's hash verification state (N-20 / N-28).
    pub fn active_source_hash_state(&self) -> Option<&HashState> {
        let sid = self.active_source_id.as_ref()?;
        self.hash_states.get(&sid.0)
    }

    /// Whether the active source's original SHA-256 hash verification has completed (N-20).
    pub fn is_active_source_hash_ready(&self) -> bool {
        matches!(
            self.active_source_hash_state(),
            Some(HashState::Ready { .. })
        )
    }

    /// Update edge-hover auto-reveal state for unpinned left sidebar / right inspector.
    pub fn update_edge_peek_state(&mut self, ctx: &egui::Context, full_rect: egui::Rect) {
        let now = Instant::now();
        let top_y = full_rect.top() + self.titlebar_height;
        let bottom_y = (full_rect.bottom() - 28.0).max(top_y + 40.0);
        let pointer = ctx.input(|i| i.pointer.hover_pos());
        let pointer_down = ctx.input(|i| i.pointer.any_down());
        let popup_open = egui::Popup::is_any_open(ctx);
        let modal_open = self.active_modal.is_some();

        let in_vertical_band = pointer.is_some_and(|p| p.y >= top_y && p.y <= bottom_y);

        // Left sidebar peek
        if self.theme.sidebar_pinned {
            self.sidebar_peek_open = false;
            self.sidebar_enter_at = None;
            self.sidebar_leave_at = None;
            self.sidebar_hover_rect = None;
        } else {
            let near_left = !modal_open
                && in_vertical_band
                && pointer.is_some_and(|p| p.x <= full_rect.left() + EDGE_PEEK_TRIGGER_PX);
            let inside_panel = self.sidebar_peek_open
                && pointer.is_some_and(|p| {
                    self.sidebar_hover_rect
                        .is_some_and(|r| r.expand(10.0).contains(p))
                });
            let (open, enter_at, leave_at) = compute_edge_peek_transition(
                self.sidebar_peek_open,
                self.sidebar_enter_at,
                self.sidebar_leave_at,
                near_left,
                inside_panel,
                pointer_down,
                popup_open || (pointer_down && self.sidebar_peek_open),
                modal_open,
                now,
            );
            self.sidebar_peek_open = open;
            self.sidebar_enter_at = enter_at;
            self.sidebar_leave_at = leave_at;
            if enter_at.is_some() || leave_at.is_some() {
                ctx.request_repaint_after(Duration::from_millis(60));
            }
        }

        // Right inspector peek
        if self.theme.inspector_pinned {
            self.inspector_peek_open = false;
            self.inspector_enter_at = None;
            self.inspector_leave_at = None;
            self.inspector_hover_rect = None;
        } else {
            let near_right = !modal_open
                && in_vertical_band
                && pointer.is_some_and(|p| p.x >= full_rect.right() - EDGE_PEEK_TRIGGER_PX);
            let inside_panel = self.inspector_peek_open
                && pointer.is_some_and(|p| {
                    self.inspector_hover_rect
                        .is_some_and(|r| r.expand(10.0).contains(p))
                });
            let (open, enter_at, leave_at) = compute_edge_peek_transition(
                self.inspector_peek_open,
                self.inspector_enter_at,
                self.inspector_leave_at,
                near_right,
                inside_panel,
                pointer_down,
                popup_open || (pointer_down && self.inspector_peek_open),
                modal_open,
                now,
            );
            self.inspector_peek_open = open;
            self.inspector_enter_at = enter_at;
            self.inspector_leave_at = leave_at;
            if enter_at.is_some() || leave_at.is_some() {
                ctx.request_repaint_after(Duration::from_millis(60));
            }
        }
    }

    pub fn can_export_current_table(&self) -> bool {
        if self.table_loading || self.exporting {
            return false;
        }
        if !self.is_active_source_hash_ready() {
            return false;
        }
        let (Some(bq), Some(sid), Some(did)) = (
            self.bound_query.as_ref(),
            self.active_source_id.as_ref(),
            self.active_dataset_id.as_ref(),
        ) else {
            return false;
        };
        bq.source_id == *sid && bq.dataset_id == *did && bq.table_req_id == self.table_req_id
    }

    pub fn run_export(&mut self, ctx: &egui::Context) {
        if !self.can_export_current_table() {
            self.set_toast(true, "当前表正在加载或查询已过期，请待加载完成后再导出");
            return;
        }
        let (Some(service), Some(bq)) = (self.service_arc(), self.bound_query.clone()) else {
            return;
        };
        if self.export_out_path.trim().is_empty() {
            self.set_toast(true, "请先选择导出输出路径");
            return;
        }
        self.exporting = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let fmt = self.export_format.clone();
        let opts = ExportOptions {
            output_path: Some(self.export_out_path.clone()),
            include_metadata_header: true,
            include_decoded_timestamps: true,
            timezone: timezone_label(self.tz_offset_secs),
            blob_mode: self.export_blob_mode.clone(),
            limit: None,
        };
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .export(&bq.query_id, fmt, opts)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::Exported { result });
            ctx.request_repaint();
        });
    }

    pub fn verify_source(&mut self, ctx: &egui::Context, source_id: SourceId) {
        let Some(service) = self.service_arc() else {
            return;
        };
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| service.verify(&source_id).map_err(|e| e.to_string()));
            let _ = tx.send(BgResult::Verified { source_id, result });
            ctx.request_repaint();
        });
    }

    pub fn load_session_log(&mut self, ctx: &egui::Context) {
        let Some(service) = self.service_arc() else {
            return;
        };
        let source_id = self.active_source_id.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let (events, chain) = catch_bg(|| {
                let events = service
                    .session_log(source_id.as_ref())
                    .map_err(|e| e.to_string());
                let chain = service.verify_session_chain().map_err(|e| e.to_string());
                (events, chain)
            })
            .unwrap_or_else(|e| (Err(e.clone()), Err(e)));
            let _ = tx.send(BgResult::SessionLogLoaded { events, chain });
            ctx.request_repaint();
        });
    }

    pub fn discover_plugins(&mut self, ctx: &egui::Context) {
        let Some(service) = self.service_arc() else {
            return;
        };
        let dir = PathBuf::from(&self.plugins_dir);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let discovered = catch_bg(|| {
                let reports = service.inspect_plugins(&dir);
                let manifests = reports.iter().map(|r| r.manifest.clone()).collect();
                (manifests, reports)
            });
            let (manifests, reports) = discovered.unwrap_or_default();
            let _ = tx.send(BgResult::PluginsDiscovered { manifests, reports });
            ctx.request_repaint();
        });
    }

    pub fn call_selected_plugin(&mut self, ctx: &egui::Context) {
        let Some(service) = self.service_arc() else {
            return;
        };
        let Some(idx) = self.selected_plugin_idx else {
            return;
        };
        let Some(manifest) = self.plugins.get(idx) else {
            return;
        };
        let plugin_id = manifest.id.clone();
        let dir = PathBuf::from(&self.plugins_dir);
        let method = self.plugin_method.trim().to_string();
        let params_raw = self.plugin_params_json.clone();
        let params: serde_json::Value = match serde_json::from_str(&params_raw) {
            Ok(v) => v,
            Err(e) => {
                self.set_toast(true, format!("插件参数 JSON 无效: {e}"));
                return;
            }
        };
        self.plugin_running = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = run_guarded_bg(|| {
                service
                    .call_plugin(&dir, &plugin_id, &method, params)
                    .map_err(|e| e.to_string())
            });
            let _ = tx.send(BgResult::PluginCalled {
                plugin_id,
                method,
                params_json: params_raw,
                result,
            });
            ctx.request_repaint();
        });
    }

    /// GLM-12: Remove a source from all UI state after backend removal/cleanup failure.
    fn detach_source_from_ui(&mut self, ctx: &egui::Context, source_id: &SourceId) {
        self.sources.retain(|s| &s.id != source_id);
        self.hash_states.remove(&source_id.0);
        self.coredata_entities.remove(&source_id.0);
        if self.active_source_id.as_ref() == Some(source_id) {
            if let Some(next) = self.sources.first().map(|s| s.id.clone()) {
                self.select_source(ctx, next);
            } else {
                self.active_source_id = None;
                self.invalidate_source_state();
            }
        }
    }

    pub fn drain_results(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgResult::WallpaperLoaded { key, result } => {
                    if key != self.wallpaper_loaded_key {
                        continue;
                    }
                    match result {
                        Ok(img) => {
                            self.wallpaper_tex = Some(upload_wallpaper_texture(ctx, img));
                        }
                        Err(e) => {
                            // N-11 item 8: do not leave a failed key sticky, so the
                            // path / auto-probe can be retried explicitly or re-selected.
                            self.wallpaper_tex = None;
                            self.wallpaper_loaded_key.clear();
                            if !self.theme.wallpaper_path.is_empty() {
                                self.set_toast(true, format!("壁纸加载失败: {e}"));
                            }
                        }
                    }
                }
                BgResult::OpenedSource { result } => {
                    self.opening_source = false;
                    match result {
                        Ok(info) => {
                            self.local_history.push_recent_file(&info.path);
                            let id = info.id.clone();
                            self.sources.retain(|s| s.id != id);
                            self.sources.push(info.clone());
                            self.set_toast(
                                false,
                                format!("已打开 {} ({})", info.name, info.format),
                            );
                            self.select_source(ctx, id);
                        }
                        Err(e) => self.set_toast(true, format!("打开检材失败: {e}")),
                    }
                }
                BgResult::ClosedSource { source_id, result } => {
                    self.closing_source = false;
                    match result {
                        Ok(report) => {
                            self.detach_source_from_ui(ctx, &source_id);
                            self.set_toast(
                                !report.ok,
                                if report.ok {
                                    "已安全关闭证据源，原件 SHA-256 校验完整无改动"
                                } else {
                                    "警告：关闭时检测到原件完整性异常，请核查！"
                                },
                            );
                        }
                        Err(e) => {
                            // GLM-12: If cleanup failed after the backend already unregistered
                            // the source (post-cleanup verify/log error or detached source),
                            // sync UI with `list_sources` so no zombie entry remains.
                            let backend_still_open = self
                                .service
                                .as_ref()
                                .and_then(|svc| svc.list_sources().ok())
                                .map(|list| list.iter().any(|s| s.id == source_id));
                            if backend_still_open == Some(false) {
                                self.detach_source_from_ui(ctx, &source_id);
                                self.set_toast(
                                    true,
                                    format!(
                                        "关闭证据源报错（已从后端注销，已同步移除界面条目）: {e}"
                                    ),
                                );
                            } else {
                                self.set_toast(true, format!("关闭证据源失败: {e}"));
                            }
                        }
                    }
                }
                BgResult::ViewModeChanged { source_id, result } => {
                    self.switching_view_mode = false;
                    match result {
                        Ok(updated) => {
                            if let Some(s) = self.sources.iter_mut().find(|s| s.id == updated.id) {
                                *s = updated;
                            }
                            if self.active_source_id.as_ref() == Some(&source_id) {
                                self.select_source(ctx, source_id);
                            }
                        }
                        Err(e) => self.set_toast(true, format!("切换视图失败: {e}")),
                    }
                }
                BgResult::FilterValidated {
                    req_id,
                    source_id,
                    dataset_id,
                    result,
                } => {
                    if req_id != self.filter_validate_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                        || self.active_dataset_id.as_ref() != Some(&dataset_id)
                    {
                        continue;
                    }
                    self.filter_validation = result;
                }
                BgResult::LoadedSourceMeta {
                    req_id,
                    source_id,
                    datasets,
                    hash,
                    coredata_entities,
                } => {
                    // N-11 item 1: ignore stale source metadata responses.
                    if req_id != self.source_meta_req_id {
                        continue;
                    }
                    // N-11 item 6: never cache hash/entity metadata for a closed source.
                    let source_open = self.sources.iter().any(|s| s.id == source_id);
                    if source_open {
                        if let Some(h) = hash {
                            let need_wait =
                                matches!(h, HashState::Pending | HashState::Computing { .. });
                            self.hash_states.insert(source_id.0.clone(), h);
                            if need_wait {
                                if let Some(svc) = self.service_arc() {
                                    let sid = source_id.clone();
                                    let tx = self.tx.clone();
                                    let ctx = ctx.clone();
                                    std::thread::spawn(move || {
                                        let waited = run_guarded_bg(|| {
                                            svc.wait_hash(&sid).map_err(|e| e.to_string())
                                        });
                                        if let Ok(state) = waited {
                                            let _ = tx.send(BgResult::HashReady {
                                                source_id: sid,
                                                state,
                                            });
                                            ctx.request_repaint();
                                        }
                                    });
                                }
                            }
                        }
                        if !coredata_entities.is_empty() {
                            self.coredata_entities
                                .insert(source_id.0.clone(), coredata_entities);
                        }
                    }
                    if self.active_source_id.as_ref() != Some(&source_id) {
                        continue;
                    }
                    match datasets {
                        Ok(list) => {
                            self.datasets = list;
                            let preserved = self.active_dataset_id.clone().filter(|did| {
                                self.datasets
                                    .iter()
                                    .any(|d| d.source_id == source_id && &d.id == did)
                            });
                            if let Some(did) = preserved {
                                // Keep the user's already-selected valid dataset across
                                // a ViewModeChanged reload instead of resetting to first.
                                self.active_dataset_id = Some(did);
                                self.load_table_page(ctx, None);
                            } else if let Some(first_id) =
                                self.datasets.first().map(|d| d.id.clone())
                            {
                                self.select_dataset(ctx, first_id);
                            } else {
                                self.active_dataset_id = None;
                                self.invalidate_dataset_state();
                            }
                            self.load_hex(ctx);
                        }
                        Err(e) => {
                            self.active_dataset_id = None;
                            self.datasets.clear();
                            self.set_toast(true, format!("加载数据集失败: {e}"));
                        }
                    }
                }
                BgResult::LoadedTable {
                    req_id,
                    source_id,
                    dataset_id,
                    schema,
                    query_id,
                    page,
                } => {
                    if req_id != self.table_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                        || self.active_dataset_id.as_ref() != Some(&dataset_id)
                    {
                        continue;
                    }
                    self.table_loading = false;
                    if let Ok(s) = schema {
                        self.active_schema = Some(Arc::new(s));
                    }
                    match page {
                        Ok(p) => {
                            self.bound_query = query_id.map(|qid| BoundQuery {
                                source_id,
                                dataset_id,
                                query_id: qid,
                                table_req_id: req_id,
                            });
                            self.rows_page = Some(Arc::new(p));
                        }
                        Err(e) => {
                            self.bound_query = None;
                            self.rows_page = None;
                            self.set_toast(true, format!("查询失败: {e}"));
                        }
                    }
                }
                BgResult::LoadedTree {
                    req_id,
                    source_id,
                    dataset_id,
                    tree,
                } => {
                    if req_id != self.tree_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                        || self.active_dataset_id.as_ref() != Some(&dataset_id)
                    {
                        continue;
                    }
                    self.tree_loading = false;
                    match tree {
                        Ok(root) => self.tree_root = Some(Arc::new(root)),
                        Err(e) => self.set_toast(true, format!("树视图加载失败: {e}")),
                    }
                }
                BgResult::LoadedHex {
                    req_id,
                    target,
                    offset,
                    total_size,
                    bytes,
                } => {
                    if req_id != self.hex_req_id
                        || self.effective_hex_target().as_ref() != Some(&target)
                    {
                        continue;
                    }
                    self.hex_loading = false;
                    match bytes {
                        Ok(b) => {
                            // DS-16: commit offset/size/bytes together only on success.
                            self.hex_offset = offset;
                            self.hex_total_size = total_size;
                            self.hex_bytes = b;
                        }
                        Err(e) => {
                            self.hex_bytes.clear();
                            self.set_toast(true, format!("读取 Hex 失败: {e}"));
                        }
                    }
                }
                BgResult::ExtractedStrings {
                    req_id,
                    target,
                    result,
                } => {
                    if req_id != self.strings_req_id
                        || self.effective_hex_target().as_ref() != Some(&target)
                    {
                        continue;
                    }
                    self.strings_loading = false;
                    match result {
                        Ok(list) => {
                            self.extracted_strings_lower =
                                list.iter().map(|item| item.text.to_lowercase()).collect();
                            self.extracted_strings = list;
                        }
                        Err(e) => {
                            self.extracted_strings.clear();
                            self.extracted_strings_lower.clear();
                            self.set_toast(true, format!("字符串提取失败: {e}"));
                        }
                    }
                }
                BgResult::LogSearched {
                    req_id,
                    source_id,
                    result,
                } => {
                    if req_id != self.log_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    self.log_loading = false;
                    match result {
                        Ok(res) => self.log_result = Some(res),
                        Err(e) => self.set_toast(true, format!("日志搜索失败: {e}")),
                    }
                }
                BgResult::LogWindowLoaded {
                    req_id,
                    source_id,
                    result,
                } => {
                    if req_id != self.log_window_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    match result {
                        Ok(w) => self.log_window = w,
                        Err(e) => self.set_toast(true, format!("读取日志上下文失败: {e}")),
                    }
                }
                BgResult::BlobDecoded {
                    req_id,
                    descriptor_gen,
                    msg_name,
                    target,
                    result,
                } => {
                    // Ignore superseded responses so a slow earlier request never
                    // clears loading state for a newer in-flight decode request.
                    if req_id != self.blob_decode_req_id
                        || self.blob_decode_target.as_ref() != Some(&target)
                    {
                        continue;
                    }
                    // DS-07 / GLM-03: the active request has returned; clear loading
                    // before dropping stale descriptor_gen / msg_name results.
                    self.blob_decode_loading = false;
                    if let Some(dg) = descriptor_gen {
                        if dg != self.pb_descriptor_gen {
                            continue;
                        }
                    }
                    if let Some(ref expected_msg) = msg_name {
                        if self.pb_descriptor_selected_msg != *expected_msg {
                            continue;
                        }
                    }
                    match result {
                        Ok(nodes) => self.blob_decode_nodes = nodes,
                        Err(e) => {
                            self.blob_decode_nodes.clear();
                            self.set_toast(true, format!("BLOB 解码失败: {e}"));
                        }
                    }
                }
                BgResult::PbDescriptorLoaded { gen, path, result } => {
                    if gen != self.pb_descriptor_gen {
                        continue;
                    }
                    self.pb_descriptor_loading = false;
                    match result {
                        Ok(msgs) if msgs.is_empty() => {
                            self.set_toast(true, "该 .binpb 描述符不包含任何消息定义");
                        }
                        Ok(msgs) => {
                            self.pb_descriptor_selected_msg = msgs[0].clone();
                            self.pb_descriptor_messages = msgs;
                            self.pb_descriptor_path = path;
                            self.set_toast(
                                false,
                                format!(
                                    "已加载 {} 个 Protobuf 消息类型",
                                    self.pb_descriptor_messages.len()
                                ),
                            );
                        }
                        Err(e) => {
                            self.set_toast(true, format!("加载描述符失败: {e}"));
                        }
                    }
                }
                BgResult::TimelineFileLoaded { req_id, result } => {
                    if req_id != self.timeline_load_req_id {
                        continue;
                    }
                    self.timeline_loading = false;
                    match result {
                        Ok(parsed) => self.apply_timeline_result(parsed),
                        Err(e) => self.set_toast(true, e),
                    }
                }
                BgResult::TimelineExported {
                    count,
                    path,
                    result,
                } => match result {
                    Ok(sha256) => {
                        let short = &sha256[..sha256.len().min(12)];
                        self.set_toast(
                            false,
                            format!("已受保护导出 {count} 条事件至 {path} (SHA-256: {short}…)"),
                        );
                    }
                    Err(e) => self.set_toast(true, format!("受保护导出失败: {e}")),
                },
                BgResult::RowLocated {
                    req_id,
                    source_id,
                    dataset_id,
                    result,
                } => {
                    if req_id != self.row_locate_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                        || self.active_dataset_id.as_ref() != Some(&dataset_id)
                    {
                        continue;
                    }
                    match result {
                        Ok(loc) => {
                            let span = ByteSpan {
                                offset: loc.offset,
                                len: 16,
                            };
                            self.jump_to_hex(
                                ctx,
                                RawTarget::SourceMain(source_id),
                                loc.offset,
                                Some(vec![span]),
                            );
                            self.set_toast(
                                false,
                                format!("已定位物理偏移 0x{:x}（页 #{}）", loc.offset, loc.page),
                            );
                        }
                        Err(e) => self.set_toast(true, format!("定位物理行失败: {e}")),
                    }
                }
                BgResult::PagesLoaded {
                    req_id,
                    source_id,
                    start_page,
                    pages,
                } => {
                    if req_id != self.pages_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    self.pages_loading = false;
                    self.pages_start = start_page;
                    match pages {
                        Ok(list) => self.pages_list = list,
                        Err(e) => self.set_toast(true, format!("加载页列表失败: {e}")),
                    }
                }
                BgResult::PageDetailLoaded {
                    req_id,
                    source_id,
                    page,
                } => {
                    if req_id != self.page_detail_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    self.page_detail_loading = false;
                    match page {
                        Ok(p) => self.page_detail = Some(Arc::new(p)),
                        Err(e) => self.set_toast(true, format!("读取页详情失败: {e}")),
                    }
                }
                BgResult::RecoveryLoaded {
                    req_id,
                    source_id,
                    query,
                    result,
                } => {
                    if req_id != self.recovery_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    self.recovering = false;
                    self.recovery_applied_query = query;
                    // GLM-02: any recovery report update/clear invalidates selected
                    // record identity/live diff so re-scan index shifts never pair
                    // old live rows with new recovered records.
                    self.invalidate_diff_state();
                    match result {
                        Ok(rep) => self.recovery_report = Some(Arc::new(rep)),
                        Err(e) => self.set_toast(true, format!("删除记录恢复失败: {e}")),
                    }
                }
                BgResult::TombstoneRestored {
                    req_id,
                    source_id,
                    result,
                } => {
                    if req_id != self.tombstone_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    self.tombstone_loading = false;
                    match result {
                        Ok(v) => self.tombstone_view = Some(v),
                        Err(e) => {
                            // GLM-41: never keep stale tombstone restore results after failure.
                            self.tombstone_view = None;
                            self.set_toast(true, format!("墓碑还原失败: {e}"));
                        }
                    }
                }
                BgResult::ByteSearchStarted {
                    req_id,
                    source_id,
                    target,
                    result,
                } => {
                    if req_id != self.search_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    match result {
                        Ok(sid) => {
                            self.active_search_id = Some(sid);
                            self.active_search_target = Some(target);
                            self.search_poll_inflight = false;
                            self.poll_byte_search(ctx, 0);
                        }
                        Err(e) => {
                            // N-11 item 5: clear stale target/state when starting fails.
                            self.active_search_id = None;
                            self.active_search_target = None;
                            self.search_status = None;
                            self.search_poll_inflight = false;
                            self.search_next_poll_at = None;
                            self.set_toast(true, format!("启动字节搜索失败: {e}"));
                        }
                    }
                }
                BgResult::ByteSearchPolled {
                    req_id,
                    source_id,
                    search_id,
                    page,
                    status,
                    hits,
                } => {
                    if req_id != self.search_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                        || self.active_search_id.as_ref() != Some(&search_id)
                    {
                        continue;
                    }
                    self.search_poll_inflight = false;
                    match status {
                        Ok(st) => {
                            let running = st.state == "running";
                            self.search_status = Some(st);
                            if running {
                                self.search_next_poll_at =
                                    Some(Instant::now() + Duration::from_millis(250));
                                ctx.request_repaint_after(Duration::from_millis(250));
                            } else {
                                self.search_next_poll_at = None;
                            }
                        }
                        Err(e) => {
                            // E-02 / N-17: Cancel backend worker AND stop polling cleanly on error.
                            if let Some(svc) = self.service.as_ref() {
                                let _ = svc.cancel_search(&search_id);
                            }
                            self.active_search_id = None;
                            self.active_search_target = None;
                            self.search_status = None;
                            self.search_next_poll_at = None;
                            self.set_toast(true, format!("字节搜索状态获取失败: {e}"));
                            continue;
                        }
                    }
                    match hits {
                        Some(Ok(p)) => {
                            if page == 0 {
                                self.search_hits = p.rows;
                                self.search_loaded_pages.clear();
                                self.search_loaded_pages.insert(0);
                            } else if self.search_loaded_pages.insert(page) {
                                self.search_hits.extend(p.rows);
                            }
                            self.search_has_more = p.has_more;
                        }
                        Some(Err(e)) => {
                            // N-11 item 5 / N-17: cancel backend worker and surface error cleanly.
                            if let Some(svc) = self.service.as_ref() {
                                let _ = svc.cancel_search(&search_id);
                            }
                            self.active_search_id = None;
                            self.active_search_target = None;
                            self.search_status = None;
                            self.search_next_poll_at = None;
                            self.set_toast(true, format!("读取字节搜索命中失败: {e}"));
                        }
                        None => {}
                    }
                }
                BgResult::SqlExecuted {
                    req_id,
                    source_id,
                    result,
                } => {
                    if req_id != self.sql_req_id
                        || self.active_source_id.as_ref() != Some(&source_id)
                    {
                        continue;
                    }
                    self.sql_loading = false;
                    match result {
                        Ok(res) => self.sql_result = Some(Arc::new(res)),
                        Err(e) => self.set_toast(true, format!("SQL 执行失败: {e}")),
                    }
                }
                BgResult::Exported { result } => {
                    self.exporting = false;
                    match result {
                        Ok(res) => {
                            self.set_toast(
                                false,
                                format!("导出完成：{} 行 -> {}", res.row_count, res.path),
                            );
                            self.last_export = Some(res);
                        }
                        Err(e) => self.set_toast(true, format!("导出失败: {e}")),
                    }
                }
                BgResult::HashReady { source_id, state } => {
                    if self.sources.iter().any(|s| s.id == source_id) {
                        self.hash_states.insert(source_id.0, state);
                    }
                }
                BgResult::Verified { source_id, result } => match result {
                    Ok(rep) => {
                        let sha = rep.current_sha256.clone().unwrap_or_default();
                        // N-11 item 6: never cache verification for an already-closed source.
                        if self.sources.iter().any(|s| s.id == source_id) && !sha.is_empty() {
                            self.hash_states.insert(
                                source_id.0,
                                HashState::Ready {
                                    sha256: sha.clone(),
                                },
                            );
                        }
                        self.set_toast(
                            !rep.ok,
                            if rep.ok {
                                format!("校验通过：SHA-256 {}…", &sha[..16.min(sha.len())])
                            } else {
                                "警告：原件哈希与打开时不一致！".to_string()
                            },
                        );
                    }
                    Err(e) => self.set_toast(true, format!("完整性校验失败: {e}")),
                },
                BgResult::SessionLogLoaded { events, chain } => {
                    // GLM-43: never silently swallow events/chain load failures.
                    let mut errors: Vec<String> = Vec::new();
                    match events {
                        Ok(ev) => self.session_events = ev,
                        Err(e) => {
                            self.session_events.clear();
                            errors.push(format!("事件加载失败: {e}"));
                        }
                    }
                    match chain {
                        Ok(ch) => self.audit_chain = Some(ch),
                        Err(e) => {
                            self.audit_chain = None;
                            errors.push(format!("哈希链校验失败: {e}"));
                        }
                    }
                    if !errors.is_empty() {
                        self.set_toast(true, format!("会话日志加载失败：{}", errors.join("；")));
                    }
                }
                BgResult::PluginsDiscovered { manifests, reports } => {
                    // N-11 item 4: keep selection only if the same plugin id still exists,
                    // otherwise drop it so call_selected_plugin never runs the wrong plugin.
                    let previous_id = self
                        .selected_plugin_idx
                        .and_then(|i| self.plugins.get(i))
                        .map(|p| p.id.clone());
                    self.plugins = manifests;
                    self.plugin_reports = reports;
                    self.selected_plugin_idx = match previous_id {
                        Some(id) => self.plugins.iter().position(|p| p.id == id),
                        None => (!self.plugins.is_empty()).then_some(0),
                    };
                }
                BgResult::PluginCalled {
                    plugin_id,
                    method,
                    params_json,
                    result,
                } => {
                    self.plugin_running = false;
                    let ok = result.is_ok();
                    self.local_history
                        .push_plugin_run(plugin_id, method, params_json, ok);
                    match result {
                        Ok(val) => {
                            self.plugin_output = serde_json::to_string_pretty(&val)
                                .unwrap_or_else(|_| val.to_string());
                        }
                        Err(e) => {
                            self.plugin_output = format!("Error: {e}");
                            self.set_toast(true, format!("插件调用失败: {e}"));
                        }
                    }
                }
                BgResult::TableDiffLoaded {
                    req_id,
                    source_id,
                    params,
                    left_has_more,
                    right_has_more,
                    result,
                } => {
                    let current_params = crate::diff_view::DiffTableParams {
                        left_dataset: self.diff_left_dataset.clone(),
                        right_dataset: self.diff_right_dataset.clone(),
                        key_col: self.diff_key_col.trim().to_string(),
                    };
                    if req_id != self.diff_req_id
                        || self.diff_mode != 0
                        || self.active_source_id.as_ref() != Some(&source_id)
                        || self
                            .diff_table_params
                            .as_ref()
                            .is_some_and(|snap| snap != &params)
                        || current_params != params
                    {
                        continue;
                    }
                    self.diff_loading = false;
                    match result {
                        Ok(rep) => {
                            self.diff_table_warnings = (
                                rep.duplicate_left_keys,
                                rep.duplicate_right_keys,
                                rep.missing_key_rows,
                            );
                            self.diff_table_has_more = (left_has_more, right_has_more);
                            self.diff_table_entries = rep.entries;
                        }
                        Err(e) => {
                            // DS-04: clear any old rows on error under new parameters.
                            self.diff_table_entries.clear();
                            self.diff_table_warnings = (0, 0, 0);
                            self.diff_table_has_more = (false, false);
                            self.set_toast(true, format!("表格对比失败: {e}"));
                        }
                    }
                }
                BgResult::RecordDiffLiveLoaded {
                    req_id,
                    source_id,
                    identity,
                    result,
                } => {
                    if req_id != self.diff_req_id
                        || self.diff_mode != 1
                        || self.active_source_id.as_ref() != Some(&source_id)
                        || self.diff_selected_rec_identity.as_ref() != Some(&identity)
                    {
                        continue;
                    }
                    self.diff_loading = false;
                    match result {
                        Ok(pairs) => {
                            self.diff_record_live = pairs;
                            self.diff_record_error = None;
                        }
                        Err(e) => {
                            self.diff_record_live.clear();
                            self.diff_record_error = Some(e);
                        }
                    }
                }
            }
        }
    }

    pub fn toggle_sort(&mut self, ctx: &egui::Context, field: String, append: bool) {
        if append {
            if let Some(existing) = self.sort_specs.iter_mut().find(|s| s.field == field) {
                existing.dir = match existing.dir {
                    SortDir::Asc => SortDir::Desc,
                    SortDir::Desc => SortDir::Asc,
                };
            } else {
                self.sort_specs.push(SortSpec {
                    field,
                    dir: SortDir::Asc,
                });
            }
        } else if self.sort_specs.len() == 1 && self.sort_specs[0].field == field {
            match self.sort_specs[0].dir {
                SortDir::Asc => self.sort_specs[0].dir = SortDir::Desc,
                SortDir::Desc => self.sort_specs.clear(),
            }
        } else {
            self.sort_specs = vec![SortSpec {
                field,
                dir: SortDir::Asc,
            }];
        }
        self.cursor_stack.clear();
        self.load_table_page(ctx, None);
    }

    /// E-11: Compute & cache timestamp candidates once per selected row instead of every frame.
    pub fn ensure_row_timestamps_cached(
        &mut self,
        schema: &DatasetSchema,
        row: &RowData,
        idx: usize,
    ) {
        let key = (
            self.table_req_id,
            idx,
            self.manual_epoch.clone(),
            self.tz_offset_secs,
        );
        if self.cached_ts_row_key.as_ref() == Some(&key) {
            return;
        }
        let Some(svc) = self.service.as_ref() else {
            return;
        };
        let manual = if self.manual_epoch == "auto" {
            None
        } else {
            Some(self.manual_epoch.as_str())
        };
        let fmt_hint = self.active_source().map(|s| s.format.as_str());
        let mut all = Vec::with_capacity(schema.fields.len());
        for (col_idx, field) in schema.fields.iter().enumerate() {
            let cell = row.values.get(col_idx).unwrap_or(&CellValue::Null);
            if matches!(cell, CellValue::BlobRef { .. } | CellValue::Null) {
                all.push(Vec::new());
            } else {
                all.push(svc.interpret_timestamp(
                    cell,
                    Some(&field.name),
                    fmt_hint,
                    manual,
                    self.tz_offset_secs,
                ));
            }
        }
        self.cached_row_timestamps = all;
        self.cached_ts_row_key = Some(key);
    }
}

impl Drop for FutileViewerApp {
    fn drop(&mut self) {
        self.close_all_sources_on_exit();
    }
}

/// E-09: Extract `ACHANGE` / `ZTOMBSTONE*` context cleanly from any CoreData change row.
pub fn extract_tombstone_context(
    schema: &DatasetSchema,
    row: &RowData,
    entity_map: Option<&HashMap<i64, String>>,
) -> Option<TombstoneContext> {
    let mut entity_id: Option<i64> = None;
    let mut entity_pk: Option<i64> = None;
    let mut change_type: Option<i64> = None;
    let mut tombstone_values: Vec<(String, String)> = Vec::new();
    let mut has_tombstone_col = false;

    for (idx, field) in schema.fields.iter().enumerate() {
        let uname = field.name.to_uppercase();
        let cell = row.values.get(idx);
        if uname == "ZENTITY" || uname == "ZCHANGEDENTITY" || uname == "Z_ENT" {
            if let Some(CellValue::Int(v)) = cell {
                if entity_id.is_none() || uname == "ZCHANGEDENTITY" {
                    entity_id = Some(*v);
                }
            }
        } else if uname == "ZENTITYPK" {
            if let Some(CellValue::Int(v)) = cell {
                entity_pk = Some(*v);
            }
        } else if uname == "ZCHANGETYPE" {
            if let Some(CellValue::Int(v)) = cell {
                change_type = Some(*v);
            }
        } else if uname.starts_with("ZTOMBSTONE") {
            has_tombstone_col = true;
            if let Some(c) = cell {
                match c {
                    CellValue::Null => {}
                    CellValue::Text(s) if !s.trim().is_empty() => {
                        tombstone_values.push((field.name.clone(), s.trim().to_string()));
                    }
                    CellValue::Int(v) => {
                        tombstone_values.push((field.name.clone(), v.to_string()));
                    }
                    CellValue::Float(v) => {
                        tombstone_values.push((field.name.clone(), v.to_string()));
                    }
                    CellValue::BlobRef { preview_hex, .. } if !preview_hex.is_empty() => {
                        tombstone_values.push((field.name.clone(), preview_hex.clone()));
                    }
                    _ => {}
                }
            }
        }
    }

    let pk = entity_pk?;
    if change_type != Some(2) && !has_tombstone_col {
        return None;
    }

    // Pick best unique token from ZTOMBSTONE* (prefer UUID-like or longest printable string >= 6 chars)
    let best_token = tombstone_values
        .iter()
        .map(|(_, v)| v)
        .filter(|v| v.len() >= 4)
        .max_by_key(|v| {
            let uuid_bonus = if v.len() >= 32 && v.contains('-') {
                1000
            } else {
                0
            };
            uuid_bonus + v.len()
        })
        .cloned();

    let resolved_table = entity_id.and_then(|eid| entity_map.and_then(|m| m.get(&eid).cloned()));

    Some(TombstoneContext {
        entity_id,
        entity_pk: pk,
        change_type,
        resolved_table,
        tombstone_values,
        best_token,
    })
}

/// E-09: Partition recovered records strictly — NEVER count unresolved-table hits as exact matches.
pub fn partition_tombstone_records(
    entity_id: Option<i64>,
    entity_pk: i64,
    resolved_table: Option<String>,
    query_token: Option<String>,
    live_row: Option<Vec<(String, String)>>,
    rep: RecoveryReport,
) -> TombstoneRestoreView {
    let mut exact_matches = Vec::new();
    let mut same_table_freeblock_matches = Vec::new();
    let mut unresolved_table_matches = Vec::new();
    let mut fallback_candidates = Vec::new();

    for rec in rep.records {
        let rowid_ok = rec.rowid == entity_pk;
        match (&resolved_table, &rec.table_name) {
            (Some(expected), Some(actual)) if rowid_ok && actual.eq_ignore_ascii_case(expected) => {
                exact_matches.push(rec);
            }
            (Some(expected), Some(actual))
                if rec.rowid == -1
                    && (rec.region_kind.eq_ignore_ascii_case("Freeblock")
                        || rec.region_kind.eq_ignore_ascii_case("UnallocatedGap"))
                    && actual.eq_ignore_ascii_case(expected) =>
            {
                if same_table_freeblock_matches.len() < 30 {
                    same_table_freeblock_matches.push(rec);
                }
            }
            (None, _) if rowid_ok => {
                unresolved_table_matches.push(rec);
            }
            _ if fallback_candidates.len() < 15 => {
                fallback_candidates.push(rec);
            }
            _ => {}
        }
    }

    TombstoneRestoreView {
        entity_id,
        entity_pk,
        resolved_table,
        query_token,
        used_token_filter: false,
        live_row,
        exact_matches,
        same_table_freeblock_matches,
        unresolved_table_matches,
        fallback_candidates,
        truncated: rep.truncated_results
            || rep.records_truncated
            || rep.truncated_pages
            || rep.wal_truncated,
    }
}

/// E-07: Normalize SQLCipher raw hex key input (`0x...`, `x'...'`, or plain hex).
pub fn normalize_sqlcipher_key(input: &str, raw_hex_flag: bool) -> (String, bool) {
    let trimmed = input.trim();
    if let Some(inner) = trimmed
        .strip_prefix("x'")
        .or_else(|| trimmed.strip_prefix("X'"))
        .and_then(|s| s.strip_suffix('\''))
    {
        return (inner.trim().to_string(), true);
    }
    if let Some(inner) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return (inner.trim().to_string(), true);
    }
    (trimmed.to_string(), raw_hex_flag)
}

/// E-10: Determine whether a recovered fragment belongs to WAL or Main DB file.
pub fn recovery_fragment_target(source_id: &SourceId, region_kind: &str) -> RawTarget {
    if region_kind.eq_ignore_ascii_case("WalOldFrame")
        || region_kind.to_ascii_lowercase().contains("wal")
    {
        RawTarget::SourceWal(source_id.clone())
    } else {
        RawTarget::SourceMain(source_id.clone())
    }
}

pub fn format_cell_short(cell: &CellValue) -> String {
    match cell {
        CellValue::Null => "NULL".to_string(),
        CellValue::Int(i) => i.to_string(),
        CellValue::Float(f) => format!("{f}"),
        CellValue::Text(s) => {
            // N-18: O(1) fast path for short strings; single-pass byte index slice otherwise.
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
                format!("[BLOB {} B · {}]", len, short)
            } else {
                format!("[BLOB {} B]", len)
            }
        }
    }
}

/// Full plain-text representation of a single cell suitable for clipboard copy.
pub fn format_cell_copy(cell: &CellValue) -> String {
    match cell {
        CellValue::Null => "NULL".to_string(),
        CellValue::Int(i) => i.to_string(),
        CellValue::Float(f) => format!("{f}"),
        CellValue::Text(s) => s.clone(),
        CellValue::BlobRef {
            len, preview_hex, ..
        } => {
            if !preview_hex.is_empty() {
                format!("BLOB({len}B): {preview_hex}")
            } else {
                format!("BLOB({len}B)")
            }
        }
    }
}

pub fn format_bytes(size: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let f = size as f64;
    if f >= GB {
        format!("{:.2} GiB", f / GB)
    } else if f >= MB {
        format!("{:.2} MiB", f / MB)
    } else if f >= KB {
        format!("{:.1} KiB", f / KB)
    } else {
        format!("{size} B")
    }
}

/// Edge-hover auto-reveal trigger distance (logical pixels from left/right window edge).
pub const EDGE_PEEK_TRIGGER_PX: f32 = 14.0;
/// Dwell delay before revealing an unpinned sidebar to avoid accidental resize/scroll triggers (N-32).
pub const EDGE_PEEK_OPEN_DELAY: Duration = Duration::from_millis(140);
/// Grace period before hiding an unpinned peek sidebar after the pointer leaves.
pub const EDGE_PEEK_CLOSE_GRACE: Duration = Duration::from_millis(260);

/// Pure state transition helper for edge-hover auto-reveal sidebars.
/// Returns `(next_open, next_enter_at, next_leave_at)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_edge_peek_transition(
    currently_open: bool,
    enter_at: Option<Instant>,
    leave_at: Option<Instant>,
    pointer_at_edge: bool,
    pointer_inside_panel: bool,
    pointer_down: bool,
    hold_open: bool,
    modal_open: bool,
    now: Instant,
) -> (bool, Option<Instant>, Option<Instant>) {
    if modal_open {
        return (false, None, None);
    }
    if !currently_open {
        // Suppress edge-hover reveal while mouse button is pressed (e.g. frameless border resize).
        if pointer_at_edge && !pointer_down {
            return match enter_at {
                Some(t) if now.duration_since(t) >= EDGE_PEEK_OPEN_DELAY => (true, None, None),
                Some(t) => (false, Some(t), None),
                None => (false, Some(now), None),
            };
        }
        return (false, None, None);
    }
    if pointer_at_edge || pointer_inside_panel || hold_open {
        return (true, None, None);
    }
    match leave_at {
        Some(t) if now.duration_since(t) >= EDGE_PEEK_CLOSE_GRACE => (false, None, None),
        Some(t) => (true, None, Some(t)),
        None => (true, None, Some(now)),
    }
}
