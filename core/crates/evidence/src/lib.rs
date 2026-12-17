//! Evidence intake, isolated working copies, integrity verification, and the
//! append-only session log.
//!
//! Original evidence is only ever opened for reading. In working-copy mode,
//! the main database and any SQLite companion files (`-wal`, `-shm`,
//! `-journal`) are copied into `<work_dir>/<source_id>/copy/`.

mod logger;
mod reader;

pub use logger::{AuditChainReport, SessionLogger};
pub use reader::ReadOnlyFileView;

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use forensic_db_service::{
    HashState, OpenMode, ServiceError, SessionEvent, SourceId, VerifyReport,
};
use sha2::{Digest, Sha256};

const COMPANION_SUFFIXES: [&str; 4] = ["-wal", "-shm", "-journal", ".crc"];
const HASH_BUFFER_BYTES: usize = 1024 * 1024;
const DEFAULT_COPY_WARN_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024 * 1024;

static NEXT_SOURCE_ID: AtomicU64 = AtomicU64::new(1);

fn generate_source_id() -> SourceId {
    let counter = NEXT_SOURCE_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    SourceId::new(format!("src-{}-{nanos}-{counter}", std::process::id()))
}

fn system_time_to_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    }
}

fn snapshot_metadata(path: &Path) -> Result<(u64, Option<i128>), ServiceError> {
    let metadata = fs::metadata(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ServiceError::NotFound(format!("evidence file not found: {}", path.display()))
        } else {
            ServiceError::Io(format!("failed to stat {}: {error}", path.display()))
        }
    })?;
    if !metadata.is_file() {
        return Err(ServiceError::InvalidArgument(format!(
            "evidence path is not a regular file: {}",
            path.display()
        )));
    }
    let mtime = metadata.modified().ok().map(system_time_to_nanos);
    Ok((metadata.len(), mtime))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn hash_file(path: &Path, mut on_progress: impl FnMut(f32)) -> io::Result<String> {
    let mut file = File::open(path)?;
    let total_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    let mut read_total: u64 = 0;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        read_total = read_total.saturating_add(read as u64);
        if total_len > 0 {
            let ratio = (read_total as f64 / total_len as f64).clamp(0.0, 0.999);
            on_progress(ratio as f32);
        }
    }
    if total_len == 0 {
        on_progress(1.0);
    }
    Ok(encode_hex(&hasher.finalize()))
}

#[derive(Debug)]
struct HashSlot {
    state: Mutex<HashState>,
    ready: Condvar,
}

impl HashSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(HashState::Pending),
            ready: Condvar::new(),
        }
    }

    fn set(&self, state: HashState) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = state;
        }
        self.ready.notify_all();
    }

    fn snapshot(&self) -> Result<HashState, ServiceError> {
        self.state
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| ServiceError::Internal("hash state lock poisoned".to_string()))
    }

    fn update_progress(&self, progress: f32) {
        if let Ok(mut guard) = self.state.lock() {
            match *guard {
                HashState::Pending | HashState::Computing { .. } => {
                    *guard = HashState::Computing { progress };
                }
                HashState::Ready { .. } | HashState::Failed { .. } => {}
            }
        }
    }

    fn wait(&self) -> Result<HashState, ServiceError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ServiceError::Internal("hash state lock poisoned".to_string()))?;
        loop {
            match &*guard {
                HashState::Ready { .. } | HashState::Failed { .. } => return Ok(guard.clone()),
                HashState::Pending | HashState::Computing { .. } => {
                    guard = self.ready.wait(guard).map_err(|_| {
                        ServiceError::Internal("hash state lock poisoned".to_string())
                    })?;
                }
            }
        }
    }
}

/// Intake snapshot of an opened evidence source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceEntry {
    pub source_id: SourceId,
    pub original_path: PathBuf,
    pub size_bytes: u64,
    pub mtime_unix_nanos: Option<i128>,
    pub mode: OpenMode,
    pub working_copy_dir: Option<PathBuf>,
    pub copy_path: Option<PathBuf>,
    pub copied_companions: Vec<String>,
}

/// Result of preparing an evidence source for read-only access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEvidence {
    pub source_id: SourceId,
    pub original_path: PathBuf,
    /// Path that downstream readers should open. This is the working copy in
    /// working-copy mode and the original path in zero-copy mode.
    pub open_path: PathBuf,
    pub size_bytes: u64,
    pub mtime_unix_nanos: Option<i128>,
    pub mode: OpenMode,
    pub working_copy_dir: Option<PathBuf>,
    pub copy_path: Option<PathBuf>,
    pub copied_files: Vec<PathBuf>,
    pub copied_companions: Vec<String>,
}

struct ActiveEvidence {
    entry: EvidenceEntry,
    slot: Arc<HashSlot>,
}

/// Manages evidence intake, working copies, hashing, and original verification.
pub struct EvidenceManager {
    sidecar_root: PathBuf,
    logger: SessionLogger,
    active: Mutex<HashMap<SourceId, Arc<ActiveEvidence>>>,
    /// Copy size above which a warning is logged (default 2 GiB).
    pub copy_warn_threshold_bytes: u64,
}

impl EvidenceManager {
    /// Create a manager rooted at `sidecar_root`, defaulting to the
    /// cross-platform local user data directory.
    pub fn new(sidecar_root: Option<PathBuf>) -> Self {
        let root = sidecar_root.unwrap_or_else(|| {
            dirs::data_local_dir()
                .unwrap_or_else(std::env::temp_dir)
                .join("ForensicDBViewer")
        });
        let logger = SessionLogger::new(&root);
        let manager = Self {
            sidecar_root: root,
            logger,
            active: Mutex::new(HashMap::new()),
            copy_warn_threshold_bytes: DEFAULT_COPY_WARN_THRESHOLD_BYTES,
        };
        manager.cleanup_orphan_working_copies();
        manager
    }

    /// Reclaim stale `<sidecar_root>/sources/<id>/copy` directories left behind
    /// by previous crashed sessions, strictly inside the default sidecar root.
    pub fn cleanup_orphan_working_copies(&self) -> usize {
        let sources_dir = self.sidecar_root.join("sources");
        let Ok(entries) = fs::read_dir(&sources_dir) else {
            return 0;
        };
        let active_ids: std::collections::HashSet<String> = self
            .active
            .lock()
            .map(|guard| guard.keys().map(|id| id.as_str().to_string()).collect())
            .unwrap_or_default();
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if active_ids.contains(name) {
                continue;
            }
            let copy_subdir = path.join("copy");
            if copy_subdir.is_dir() && fs::remove_dir_all(&copy_subdir).is_ok() {
                let _ = fs::remove_dir(&path);
                removed += 1;
            }
        }
        removed
    }

    pub fn sidecar_root(&self) -> &Path {
        &self.sidecar_root
    }

    pub fn logger(&self) -> &SessionLogger {
        &self.logger
    }

    /// Open an evidence source in the requested isolation mode.
    ///
    /// The original file is only ever opened for reading (or stat'ed).
    pub fn open_evidence(
        &self,
        original_path: &Path,
        mode: OpenMode,
    ) -> Result<PreparedEvidence, ServiceError> {
        let (size_bytes, mtime_unix_nanos) = snapshot_metadata(original_path)?;
        let file_name = original_path
            .file_name()
            .ok_or_else(|| {
                ServiceError::InvalidArgument(format!(
                    "evidence path has no file name: {}",
                    original_path.display()
                ))
            })?
            .to_os_string();

        let mut companions: Vec<(OsString, PathBuf)> = Vec::new();
        for suffix in COMPANION_SUFFIXES {
            let mut companion_name = file_name.clone();
            companion_name.push(suffix);
            let companion_path = original_path.with_file_name(&companion_name);
            if companion_path.is_file() {
                companions.push((companion_name, companion_path));
            }
        }

        let source_id = generate_source_id();
        let slot = Arc::new(HashSlot::new());

        match mode.clone() {
            OpenMode::WorkingCopy { copy_dir } => {
                let base_dir = match copy_dir {
                    Some(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
                    Some(_) => {
                        return Err(ServiceError::InvalidArgument(
                            "copy_dir must not be empty".to_string(),
                        ))
                    }
                    None => self.sidecar_root.join("sources"),
                };
                let working_copy_dir = base_dir.join(source_id.as_str()).join("copy");
                fs::create_dir_all(&working_copy_dir).map_err(|error| {
                    ServiceError::Io(format!(
                        "failed to create working copy directory {}: {error}",
                        working_copy_dir.display()
                    ))
                })?;
                let mut copy_guard = WorkingCopyCleanupGuard::new(
                    working_copy_dir.clone(),
                    original_path.to_path_buf(),
                );

                let copy_path = working_copy_dir.join(&file_name);
                copy_file(original_path, &copy_path)?;

                let mut copied_files = vec![copy_path.clone()];
                let mut copied_companions = Vec::new();
                for (companion_name, companion_source) in &companions {
                    let companion_dest = working_copy_dir.join(companion_name);
                    copy_file(companion_source, &companion_dest)?;
                    copied_files.push(companion_dest);
                    copied_companions.push(companion_name.to_string_lossy().into_owned());
                }

                let entry = EvidenceEntry {
                    source_id: source_id.clone(),
                    original_path: original_path.to_path_buf(),
                    size_bytes,
                    mtime_unix_nanos,
                    mode: mode.clone(),
                    working_copy_dir: Some(working_copy_dir.clone()),
                    copy_path: Some(copy_path.clone()),
                    copied_companions: copied_companions.clone(),
                };

                let mut meta = BTreeMap::new();
                meta.insert("path".to_string(), original_path.display().to_string());
                meta.insert("mode".to_string(), "working_copy".to_string());
                meta.insert("zero_copy".to_string(), "false".to_string());
                meta.insert("size_bytes".to_string(), size_bytes.to_string());
                meta.insert(
                    "mtime_unix_nanos".to_string(),
                    mtime_unix_nanos
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".to_string()),
                );
                meta.insert(
                    "working_copy_dir".to_string(),
                    working_copy_dir.display().to_string(),
                );
                meta.insert("companions".to_string(), copied_companions.join(","));
                self.logger.log(Some(source_id.clone()), "open", meta)?;

                if size_bytes > self.copy_warn_threshold_bytes {
                    let mut warn_meta = BTreeMap::new();
                    warn_meta.insert("code".to_string(), "copy_threshold_exceeded".to_string());
                    warn_meta.insert("size_bytes".to_string(), size_bytes.to_string());
                    warn_meta.insert(
                        "threshold_bytes".to_string(),
                        self.copy_warn_threshold_bytes.to_string(),
                    );
                    let _ = self
                        .logger
                        .log(Some(source_id.clone()), "warning", warn_meta);
                }

                self.insert_active(ActiveEvidence {
                    entry: entry.clone(),
                    slot: slot.clone(),
                })?;

                let logger = self.logger.clone();
                let worker_source_id = source_id.clone();
                let worker_original = original_path.to_path_buf();
                let worker_copy = copy_path.clone();
                let worker_slot = slot.clone();
                if let Err(error) = std::thread::Builder::new()
                    .name("evidence-hash".to_string())
                    .spawn(move || {
                        run_working_copy_hash(
                            logger,
                            worker_source_id,
                            &worker_original,
                            &worker_copy,
                            &worker_slot,
                        );
                    })
                {
                    self.remove_active(&source_id);
                    slot.set(HashState::Failed {
                        error: error.to_string(),
                    });
                    return Err(ServiceError::Internal(format!(
                        "failed to spawn hash worker: {error}"
                    )));
                }

                copy_guard.disarm();

                Ok(PreparedEvidence {
                    source_id,
                    original_path: original_path.to_path_buf(),
                    open_path: copy_path.clone(),
                    size_bytes,
                    mtime_unix_nanos,
                    mode,
                    working_copy_dir: Some(working_copy_dir),
                    copy_path: Some(copy_path),
                    copied_files,
                    copied_companions,
                })
            }
            OpenMode::ZeroCopyImmutable => {
                let entry = EvidenceEntry {
                    source_id: source_id.clone(),
                    original_path: original_path.to_path_buf(),
                    size_bytes,
                    mtime_unix_nanos,
                    mode: mode.clone(),
                    working_copy_dir: None,
                    copy_path: None,
                    copied_companions: Vec::new(),
                };

                let mut meta = BTreeMap::new();
                meta.insert("path".to_string(), original_path.display().to_string());
                meta.insert("mode".to_string(), "zero_copy_immutable".to_string());
                meta.insert("zero_copy".to_string(), "true".to_string());
                meta.insert("size_bytes".to_string(), size_bytes.to_string());
                meta.insert(
                    "mtime_unix_nanos".to_string(),
                    mtime_unix_nanos
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".to_string()),
                );
                self.logger.log(Some(source_id.clone()), "open", meta)?;

                self.insert_active(ActiveEvidence {
                    entry,
                    slot: slot.clone(),
                })?;

                let logger = self.logger.clone();
                let worker_source_id = source_id.clone();
                let worker_original = original_path.to_path_buf();
                let worker_slot = slot.clone();
                if let Err(error) = std::thread::Builder::new()
                    .name("evidence-hash".to_string())
                    .spawn(move || {
                        run_zero_copy_hash(
                            logger,
                            worker_source_id,
                            &worker_original,
                            &worker_slot,
                        );
                    })
                {
                    self.remove_active(&source_id);
                    slot.set(HashState::Failed {
                        error: error.to_string(),
                    });
                    return Err(ServiceError::Internal(format!(
                        "failed to spawn hash worker: {error}"
                    )));
                }

                Ok(PreparedEvidence {
                    source_id,
                    original_path: original_path.to_path_buf(),
                    open_path: original_path.to_path_buf(),
                    size_bytes,
                    mtime_unix_nanos,
                    mode,
                    working_copy_dir: None,
                    copy_path: None,
                    copied_files: Vec::new(),
                    copied_companions: Vec::new(),
                })
            }
        }
    }

    fn insert_active(&self, active: ActiveEvidence) -> Result<(), ServiceError> {
        let source_id = active.entry.source_id.clone();
        let mut guard = self
            .active
            .lock()
            .map_err(|_| ServiceError::Internal("active evidence lock poisoned".to_string()))?;
        guard.insert(source_id, Arc::new(active));
        Ok(())
    }

    fn lookup_active(&self, source_id: &SourceId) -> Result<Arc<ActiveEvidence>, ServiceError> {
        let guard = self
            .active
            .lock()
            .map_err(|_| ServiceError::Internal("active evidence lock poisoned".to_string()))?;
        guard.get(source_id).cloned().ok_or_else(|| {
            ServiceError::NotFound(format!("evidence source is not open: {source_id}"))
        })
    }

    fn remove_active(&self, source_id: &SourceId) -> Option<Arc<ActiveEvidence>> {
        self.active
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(source_id))
    }

    /// Current state of the background original-evidence SHA-256 computation.
    pub fn hash_status(&self, source_id: &SourceId) -> Result<HashState, ServiceError> {
        let active = self.lookup_active(source_id)?;
        active.slot.snapshot()
    }

    /// Block until the background hash finishes and return its final state.
    pub fn wait_hash(&self, source_id: &SourceId) -> Result<HashState, ServiceError> {
        let active = self.lookup_active(source_id)?;
        active.slot.wait()
    }

    /// Re-check the original evidence against the intake snapshot.
    pub fn verify_original(
        &self,
        source_id: &SourceId,
        rehash: bool,
    ) -> Result<VerifyReport, ServiceError> {
        let active = self.lookup_active(source_id)?;
        let entry = &active.entry;

        let (current_size, current_mtime) = snapshot_metadata(&entry.original_path)?;
        let mtime_unchanged = current_mtime == entry.mtime_unix_nanos;
        let size_unchanged = current_size == entry.size_bytes;

        let mut warnings = Vec::new();
        let mut ok = true;
        if !mtime_unchanged {
            ok = false;
            warnings.push(format!(
                "original mtime changed (recorded {:?}, current {:?})",
                entry.mtime_unix_nanos, current_mtime
            ));
        }
        if !size_unchanged {
            ok = false;
            warnings.push(format!(
                "original size changed (recorded {}, current {})",
                entry.size_bytes, current_size
            ));
        }

        let state = if rehash {
            active.slot.wait()?
        } else {
            active.slot.snapshot()?
        };
        let recorded_sha256 = match state {
            HashState::Ready { sha256 } => Some(sha256),
            _ => None,
        };

        let mut current_sha256 = None;
        let mut hash_matches = None;
        if rehash {
            match hash_file(&entry.original_path, |_| {}) {
                Ok(current) => {
                    let matches = recorded_sha256
                        .as_ref()
                        .map(|recorded| recorded == &current);
                    hash_matches = matches;
                    if matches == Some(false) {
                        ok = false;
                        warnings.push("original sha256 mismatch".to_string());
                    }
                    if recorded_sha256.is_none() {
                        ok = false;
                        warnings.push("recorded sha256 unavailable".to_string());
                    }
                    current_sha256 = Some(current);
                }
                Err(error) => {
                    ok = false;
                    warnings.push(format!(
                        "failed to read original for sha256 verification: {error}"
                    ));
                }
            }
        }

        let mut meta = BTreeMap::new();
        meta.insert("ok".to_string(), ok.to_string());
        meta.insert("rehash".to_string(), rehash.to_string());
        meta.insert("mtime_unchanged".to_string(), mtime_unchanged.to_string());
        meta.insert("size_unchanged".to_string(), size_unchanged.to_string());
        meta.insert(
            "hash_matches".to_string(),
            hash_matches
                .map(|v| v.to_string())
                .unwrap_or_else(|| "not_checked".to_string()),
        );
        self.logger.log(Some(source_id.clone()), "verify", meta)?;
        if !ok {
            let mut warn_meta = BTreeMap::new();
            warn_meta.insert("code".to_string(), "original_modified".to_string());
            warn_meta.insert("warnings".to_string(), warnings.join("; "));
            self.logger
                .log(Some(source_id.clone()), "warning", warn_meta)?;
        }

        Ok(VerifyReport {
            source_id: source_id.clone(),
            ok,
            recorded_sha256,
            current_sha256,
            hash_matches,
            mtime_unchanged,
            warnings,
        })
    }

    /// Enforce the SHA-256 export gate: returns the verified hex digest only
    /// when background hashing has completed (`HashState::Ready`).
    pub fn ensure_hash_ready(&self, source_id: &SourceId) -> Result<String, ServiceError> {
        let state = self.hash_status(source_id)?;
        match state {
            HashState::Ready { sha256 } => Ok(sha256),
            HashState::Pending | HashState::Computing { .. } => Err(ServiceError::InvalidArgument(
                "SHA-256 哈希校验尚未完成，请等待校验完成后再导出".to_string(),
            )),
            HashState::Failed { error } => Err(ServiceError::Io(format!(
                "SHA-256 哈希校验失败，无法导出: {error}"
            ))),
        }
    }

    /// Open a streaming read-only view (`memmap2` with paged fallback) over the
    /// active source's readable path without mutating the original evidence.
    pub fn open_readonly_view(&self, source_id: &SourceId) -> Result<ReadOnlyFileView, ServiceError> {
        let active = self.lookup_active(source_id)?;
        let target = active
            .entry
            .copy_path
            .as_deref()
            .unwrap_or(active.entry.original_path.as_path());
        ReadOnlyFileView::open(target).map_err(|error| {
            ServiceError::Io(format!(
                "failed to open read-only view for {}: {error}",
                target.display()
            ))
        })
    }

    /// Verify the original, log `close`, remove from active map, and delete
    /// any app-owned working-copy directory (never touching `original_path`).
    pub fn close_evidence(&self, source_id: &SourceId) -> Result<VerifyReport, ServiceError> {
        let active = self.lookup_active(source_id)?;
        let working_copy_dir = active.entry.working_copy_dir.clone();
        let original_path = active.entry.original_path.clone();
        let verify_result = self.verify_original(source_id, true);

        let mut meta = BTreeMap::new();
        meta.insert("ok".to_string(), verify_result.is_ok().to_string());
        if let Ok(report) = &verify_result {
            meta.insert("verified_ok".to_string(), report.ok.to_string());
        }
        let close_log = self.logger.log(Some(source_id.clone()), "close", meta);
        self.remove_active(source_id);

        if let Some(copy_dir) = working_copy_dir {
            // Defensive guard: never delete the original evidence or its parent directory.
            let is_original = copy_dir == original_path
                || original_path
                    .parent()
                    .is_some_and(|parent| parent == copy_dir);
            if !is_original && copy_dir.exists() {
                let _ = fs::remove_dir_all(&copy_dir);
                if let Some(parent) = copy_dir.parent() {
                    // Remove empty `<sidecar>/sources/<source_id>` wrapper if empty.
                    let _ = fs::remove_dir(parent);
                }
            }
        }

        let report = verify_result?;
        close_log?;
        Ok(report)
    }
}

struct WorkingCopyCleanupGuard {
    dir: Option<PathBuf>,
    original: PathBuf,
}

impl WorkingCopyCleanupGuard {
    fn new(dir: PathBuf, original: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            original,
        }
    }

    fn disarm(&mut self) {
        self.dir = None;
    }
}

impl Drop for WorkingCopyCleanupGuard {
    fn drop(&mut self) {
        if let Some(copy_dir) = self.dir.take() {
            let is_original = copy_dir == self.original
                || self
                    .original
                    .parent()
                    .is_some_and(|parent| parent == copy_dir);
            if !is_original && copy_dir.exists() {
                let _ = fs::remove_dir_all(&copy_dir);
                if let Some(parent) = copy_dir.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }
        }
    }
}

fn copy_file(source: &Path, destination: &Path) -> Result<u64, ServiceError> {
    fs::copy(source, destination).map_err(|error| {
        ServiceError::Io(format!(
            "failed to copy {} to {}: {error}",
            source.display(),
            destination.display()
        ))
    })
}

fn run_working_copy_hash(
    logger: SessionLogger,
    source_id: SourceId,
    original: &Path,
    copy: &Path,
    slot: &HashSlot,
) {
    slot.update_progress(0.0);
    match hash_file(original, |progress| slot.update_progress(progress)) {
        Ok(original_sha) => {
            match hash_file(copy, |_| {}) {
                Ok(copy_sha) => {
                    let mut meta = BTreeMap::new();
                    meta.insert("original_sha256".to_string(), original_sha.clone());
                    meta.insert("copy_sha256".to_string(), copy_sha.clone());
                    if original_sha == copy_sha {
                        meta.insert("match".to_string(), "true".to_string());
                        let _ = logger.log(Some(source_id.clone()), "copy_verified", meta);
                        slot.set(HashState::Ready {
                            sha256: original_sha,
                        });
                    } else {
                        meta.insert("code".to_string(), "copy_hash_mismatch".to_string());
                        meta.insert("match".to_string(), "false".to_string());
                        let _ = logger.log(Some(source_id.clone()), "warning", meta);
                        slot.set(HashState::Failed {
                            error: format!(
                                "working copy SHA-256 mismatch (original={original_sha}, copy={copy_sha})"
                            ),
                        });
                    }
                }
                Err(error) => {
                    let mut meta = BTreeMap::new();
                    meta.insert("code".to_string(), "copy_hash_failed".to_string());
                    meta.insert("error".to_string(), error.to_string());
                    let _ = logger.log(Some(source_id.clone()), "warning", meta);
                    slot.set(HashState::Failed {
                        error: format!("working copy SHA-256 failed: {error}"),
                    });
                }
            }
        }
        Err(error) => {
            let mut meta = BTreeMap::new();
            meta.insert("code".to_string(), "original_hash_failed".to_string());
            meta.insert("error".to_string(), error.to_string());
            let _ = logger.log(Some(source_id.clone()), "warning", meta);
            slot.set(HashState::Failed {
                error: error.to_string(),
            });
        }
    }
}

fn run_zero_copy_hash(
    logger: SessionLogger,
    source_id: SourceId,
    original: &Path,
    slot: &HashSlot,
) {
    slot.update_progress(0.0);
    match hash_file(original, |progress| slot.update_progress(progress)) {
        Ok(sha256) => slot.set(HashState::Ready { sha256 }),
        Err(error) => {
            let mut meta = BTreeMap::new();
            meta.insert("code".to_string(), "original_hash_failed".to_string());
            meta.insert("error".to_string(), error.to_string());
            let _ = logger.log(Some(source_id), "warning", meta);
            slot.set(HashState::Failed {
                error: error.to_string(),
            });
        }
    }
}

/// Re-exported helper type used in tests and callers inspecting session events.
pub type LoggedEvent = SessionEvent;

#[cfg(test)]
mod tests;
