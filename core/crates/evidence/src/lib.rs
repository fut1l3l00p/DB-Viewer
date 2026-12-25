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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futileviewer_service::{
    HashState, OpenMode, ServiceError, SessionEvent, SourceId, VerifyReport,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const COMPANION_SUFFIXES: [&str; 4] = ["-wal", "-shm", "-journal", ".crc"];
const HASH_BUFFER_BYTES: usize = 1024 * 1024;
const COPY_CHUNK_BYTES: usize = 256 * 1024;
const DEFAULT_COPY_WARN_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const OWNER_LEASE_FILE: &str = ".owner.json";
const OWNER_LOCK_FILE: &str = ".owner.lock";
const DEFAULT_ORPHAN_STALE_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// Bounded wait for any background SHA-256 worker during normal close.
const DEFAULT_CLOSE_HASH_WAIT: Duration = Duration::from_secs(2);
/// Bounded grace wait for a cancelled hash worker to release its file handles.
const CANCELLED_HASH_GRACE_WAIT: Duration = Duration::from_millis(500);

static NEXT_SOURCE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
static LIVE_INSTANCE_IDS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkingCopyOwnerLease {
    pid: u32,
    instance_id: String,
    created_at_unix_secs: u64,
}

fn live_instances() -> &'static Mutex<HashSet<String>> {
    LIVE_INSTANCE_IDS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn register_instance_id() -> String {
    let counter = NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let id = format!("inst-{}-{nanos}-{counter}", std::process::id());
    if let Ok(mut guard) = live_instances().lock() {
        guard.insert(id.clone());
    }
    id
}

fn unregister_instance_id(id: &str) {
    if let Ok(mut guard) = live_instances().lock() {
        guard.remove(id);
    }
}

fn is_live_local_instance(id: &str) -> bool {
    live_instances()
        .lock()
        .map(|guard| guard.contains(id))
        .unwrap_or(true)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(windows)]
fn windows_pid_definitely_dead(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit_handle: i32, process_id: u32) -> *mut std::ffi::c_void;
        fn GetExitCodeProcess(process: *mut std::ffi::c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }

    // SAFETY: Standard Win32 read-only process status query; handle is always closed.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            // ERROR_INVALID_PARAMETER means no process with this PID exists.
            // ERROR_ACCESS_DENIED (5) means the process exists (owned by another user/elevated).
            return GetLastError() == ERROR_INVALID_PARAMETER;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        if ok == 0 {
            return false;
        }
        exit_code != STILL_ACTIVE
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn unix_pid_definitely_dead(pid: u32) -> bool {
    const ESRCH: i32 = 3;
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let Ok(pid_i32) = i32::try_from(pid) else {
        return true;
    };
    // SAFETY: POSIX `kill(pid, 0)` performs existence check without sending a signal.
    let rc = unsafe { kill(pid_i32, 0) };
    if rc == 0 {
        return false;
    }
    io::Error::last_os_error().raw_os_error() == Some(ESRCH)
}

fn is_external_pid_definitely_dead(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        !Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(windows)]
    {
        windows_pid_definitely_dead(pid)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        unix_pid_definitely_dead(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

fn acquire_owner_lock(source_dir: &Path) -> Result<File, ServiceError> {
    let lock_path = source_dir.join(OWNER_LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| {
            ServiceError::Io(format!(
                "failed to open working copy lock {}: {e}",
                lock_path.display()
            ))
        })?;
    file.try_lock().map_err(|e| {
        ServiceError::Io(format!(
            "failed to acquire exclusive lock on {}: {e}",
            lock_path.display()
        ))
    })?;
    Ok(file)
}

fn write_owner_lease(source_dir: &Path, instance_id: &str) -> Result<(), ServiceError> {
    let lease = WorkingCopyOwnerLease {
        pid: std::process::id(),
        instance_id: instance_id.to_string(),
        created_at_unix_secs: now_unix_secs(),
    };
    let bytes = serde_json::to_vec(&lease)
        .map_err(|e| ServiceError::Internal(format!("serialize owner lease failed: {e}")))?;
    fs::write(source_dir.join(OWNER_LEASE_FILE), bytes).map_err(|e| {
        ServiceError::Io(format!(
            "failed to write working copy owner lease in {}: {e}",
            source_dir.display()
        ))
    })
}

fn is_orphan_dir_reclaimable(source_dir: &Path, copy_subdir: &Path, max_age: Duration) -> bool {
    let now = now_unix_secs();
    let max_age_secs = max_age.as_secs();

    // 1. If an exclusive `.owner.lock` file exists, probe OS-level file lock first.
    //    If another live process/instance holds the lock, NEVER reclaim regardless of age.
    let lock_path = source_dir.join(OWNER_LOCK_FILE);
    let has_lock_file = lock_path.is_file();
    if has_lock_file {
        let Ok(probe_file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
            return false;
        };
        if probe_file.try_lock().is_err() {
            return false;
        }
        // Lock was free — drop immediately so subsequent cleanup can remove the file on Windows.
        drop(probe_file);
    }

    // 2. Inspect `.owner.json` lease metadata.
    let lease_path = source_dir.join(OWNER_LEASE_FILE);
    if let Ok(raw) = fs::read(&lease_path) {
        if let Ok(lease) = serde_json::from_slice::<WorkingCopyOwnerLease>(&raw) {
            if lease.pid == std::process::id() {
                if is_live_local_instance(&lease.instance_id) {
                    return false;
                }
                return true;
            }
            // External PID: NEVER reclaim while the external process is alive or
            // cannot be proven dead, even if created_at_unix_secs > 24h!
            if !is_external_pid_definitely_dead(lease.pid) {
                return false;
            }
            // External PID is confirmed dead: reclaim once stale age is reached (or lock is released & stale).
            return now.saturating_sub(lease.created_at_unix_secs) >= max_age_secs;
        }
    }

    // 3. No readable owner lease: reclaim only if lock is absent/free AND copy_subdir mtime >= max_age.
    let Ok(meta) = fs::metadata(copy_subdir) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(elapsed) = SystemTime::now().duration_since(modified) else {
        return false;
    };
    elapsed >= max_age
}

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

fn hash_file(path: &Path, on_progress: impl FnMut(f32)) -> io::Result<String> {
    hash_file_cancellable(path, None, on_progress)
}

fn hash_file_cancellable(
    path: &Path,
    cancel: Option<&AtomicBool>,
    mut on_progress: impl FnMut(f32),
) -> io::Result<String> {
    let mut file = File::open(path)?;
    let total_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    let mut read_total: u64 = 0;
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "background hash cancelled",
            ));
        }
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

    /// Bounded wait for the background hash state. Returns `Ok(None)` if the
    /// deadline expires while the worker is still `Pending`/`Computing`.
    fn wait_timeout(&self, timeout: Duration) -> Result<Option<HashState>, ServiceError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(24 * 60 * 60));
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ServiceError::Internal("hash state lock poisoned".to_string()))?;
        loop {
            match &*guard {
                HashState::Ready { .. } | HashState::Failed { .. } => {
                    return Ok(Some(guard.clone()))
                }
                HashState::Pending | HashState::Computing { .. } => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(None);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let (next_guard, _) =
                        self.ready.wait_timeout(guard, remaining).map_err(|_| {
                            ServiceError::Internal("hash state lock poisoned".to_string())
                        })?;
                    guard = next_guard;
                }
            }
        }
    }
}

fn wait_hash_done_bounded(done: &(Mutex<bool>, Condvar), timeout: Duration) -> bool {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(24 * 60 * 60));
    let Ok(mut guard) = done.0.lock() else {
        return false;
    };
    while !*guard {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline.saturating_duration_since(now);
        match done.1.wait_timeout(guard, remaining) {
            Ok((next_guard, _)) => guard = next_guard,
            Err(_) => return false,
        }
    }
    true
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
    hash_cancel: Arc<AtomicBool>,
    hash_done: Arc<(Mutex<bool>, Condvar)>,
    /// OS-level exclusive lock held for the full lifetime of a working copy.
    owner_lock: Mutex<Option<File>>,
}

impl ActiveEvidence {
    fn take_owner_lock(&self) -> Option<File> {
        self.owner_lock
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    fn restore_owner_lock_from(&self, copy_dir: &Path) {
        // The lock file lives in the wrapper directory that owns the `copy` subdir.
        let wrapper_dir = copy_dir.parent().unwrap_or(copy_dir);
        if let Ok(lock) = acquire_owner_lock(wrapper_dir) {
            if let Ok(mut guard) = self.owner_lock.lock() {
                *guard = Some(lock);
            }
        }
    }
}

/// Manages evidence intake, working copies, hashing, and original verification.
pub struct EvidenceManager {
    sidecar_root: PathBuf,
    instance_id: String,
    logger: SessionLogger,
    active: Mutex<HashMap<SourceId, Arc<ActiveEvidence>>>,
    /// Copy size above which a warning is logged (default 2 GiB).
    pub copy_warn_threshold_bytes: u64,
}

impl Drop for EvidenceManager {
    fn drop(&mut self) {
        unregister_instance_id(&self.instance_id);
    }
}

impl EvidenceManager {
    /// Create a manager rooted at `sidecar_root`, defaulting to the
    /// cross-platform local user data directory.
    pub fn new(sidecar_root: Option<PathBuf>) -> Self {
        let root = sidecar_root.unwrap_or_else(|| {
            dirs::data_local_dir()
                .unwrap_or_else(std::env::temp_dir)
                .join("futileviewer")
        });
        let logger = SessionLogger::new(&root);
        let instance_id = register_instance_id();
        let manager = Self {
            sidecar_root: root,
            instance_id,
            logger,
            active: Mutex::new(HashMap::new()),
            copy_warn_threshold_bytes: DEFAULT_COPY_WARN_THRESHOLD_BYTES,
        };
        manager.cleanup_orphan_working_copies();
        manager
    }

    /// Reclaim stale `<sidecar_root>/sources/<id>/copy` directories left behind
    /// by previous crashed sessions, strictly inside the default sidecar root.
    ///
    /// Directories owned by a live `EvidenceManager` instance (in-process or
    /// unexpired cross-process) are never removed.
    pub fn cleanup_orphan_working_copies(&self) -> usize {
        self.cleanup_orphan_working_copies_with_max_age(DEFAULT_ORPHAN_STALE_AGE)
    }

    /// Reclaim stale `<sidecar_root>/sources/<id>/copy` directories whose owner
    /// lease is dead/expired beyond `max_age`.
    pub fn cleanup_orphan_working_copies_with_max_age(&self, max_age: Duration) -> usize {
        let sources_dir = self.sidecar_root.join("sources");
        let Ok(entries) = fs::read_dir(&sources_dir) else {
            return 0;
        };
        let active_ids: HashSet<String> = self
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
            if !copy_subdir.is_dir() {
                continue;
            }
            if !is_orphan_dir_reclaimable(&path, &copy_subdir, max_age) {
                continue;
            }
            if fs::remove_dir_all(&copy_subdir).is_ok() {
                let _ = fs::remove_file(path.join(OWNER_LOCK_FILE));
                let _ = fs::remove_file(path.join(OWNER_LEASE_FILE));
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
        self.open_evidence_with_deadline(original_path, mode, None)
    }

    /// Open an evidence source with an optional wall-clock `deadline` enforced
    /// during chunked working-copy creation.
    pub fn open_evidence_with_deadline(
        &self,
        original_path: &Path,
        mode: OpenMode,
        deadline: Option<Instant>,
    ) -> Result<PreparedEvidence, ServiceError> {
        self.open_evidence_internal(original_path, mode, deadline, true)
    }

    /// Open a temporary evidence source (e.g. for plugin host SQLite queries)
    /// with wall-clock `deadline` and WITHOUT spawning background full-file
    /// SHA-256 hashing so cleanup after timeout is immediate.
    pub fn open_evidence_ephemeral_with_deadline(
        &self,
        original_path: &Path,
        mode: OpenMode,
        deadline: Option<Instant>,
    ) -> Result<PreparedEvidence, ServiceError> {
        self.open_evidence_internal(original_path, mode, deadline, false)
    }

    fn open_evidence_internal(
        &self,
        original_path: &Path,
        mode: OpenMode,
        deadline: Option<Instant>,
        spawn_hash_worker: bool,
    ) -> Result<PreparedEvidence, ServiceError> {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(ServiceError::Cancelled(
                "open evidence timed out before start".to_string(),
            ));
        }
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
                let source_wrapper_dir = base_dir.join(source_id.as_str());
                let working_copy_dir = source_wrapper_dir.join("copy");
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
                let owner_lock = acquire_owner_lock(&source_wrapper_dir)?;
                write_owner_lease(&source_wrapper_dir, &self.instance_id)?;

                let copy_path = working_copy_dir.join(&file_name);
                copy_file_with_deadline(original_path, &copy_path, deadline)?;

                let mut copied_files = vec![copy_path.clone()];
                let mut copied_companions = Vec::new();
                for (companion_name, companion_source) in &companions {
                    let companion_dest = working_copy_dir.join(companion_name);
                    copy_file_with_deadline(companion_source, &companion_dest, deadline)?;
                    copied_files.push(companion_dest);
                    copied_companions.push(companion_name.to_string_lossy().into_owned());
                }

                // R2-02: Re-check deadline immediately after copying before logging/hashing.
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    return Err(ServiceError::Cancelled(
                        "open evidence timed out after working copy".to_string(),
                    ));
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

                let hash_cancel = Arc::new(AtomicBool::new(false));
                let hash_done = Arc::new((Mutex::new(!spawn_hash_worker), Condvar::new()));
                self.insert_active(ActiveEvidence {
                    entry: entry.clone(),
                    slot: slot.clone(),
                    hash_cancel: hash_cancel.clone(),
                    hash_done: hash_done.clone(),
                    owner_lock: Mutex::new(Some(owner_lock)),
                })?;

                if spawn_hash_worker {
                    let logger = self.logger.clone();
                    let worker_source_id = source_id.clone();
                    let worker_original = original_path.to_path_buf();
                    let worker_copy = copy_path.clone();
                    let worker_slot = slot.clone();
                    let worker_cancel = hash_cancel.clone();
                    let worker_done = hash_done.clone();
                    if let Err(error) = std::thread::Builder::new()
                        .name("evidence-hash".to_string())
                        .spawn(move || {
                            run_working_copy_hash(
                                logger,
                                worker_source_id,
                                &worker_original,
                                &worker_copy,
                                &worker_slot,
                                &worker_cancel,
                                &worker_done,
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

                let hash_cancel = Arc::new(AtomicBool::new(false));
                let hash_done = Arc::new((Mutex::new(!spawn_hash_worker), Condvar::new()));
                self.insert_active(ActiveEvidence {
                    entry,
                    slot: slot.clone(),
                    hash_cancel: hash_cancel.clone(),
                    hash_done: hash_done.clone(),
                    owner_lock: Mutex::new(None),
                })?;

                if spawn_hash_worker {
                    let logger = self.logger.clone();
                    let worker_source_id = source_id.clone();
                    let worker_original = original_path.to_path_buf();
                    let worker_slot = slot.clone();
                    let worker_cancel = hash_cancel.clone();
                    let worker_done = hash_done.clone();
                    if let Err(error) = std::thread::Builder::new()
                        .name("evidence-hash".to_string())
                        .spawn(move || {
                            run_zero_copy_hash(
                                logger,
                                worker_source_id,
                                &worker_original,
                                &worker_slot,
                                &worker_cancel,
                                &worker_done,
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

    /// Whether `source_id` is still registered as an active evidence source.
    pub fn is_active(&self, source_id: &SourceId) -> bool {
        self.active
            .lock()
            .map(|guard| guard.contains_key(source_id))
            .unwrap_or(false)
    }

    /// Verify that an active source's working-copy main file and all copied
    /// companions (e.g. `-wal`, `-shm`, `-journal`) are still intact on disk
    /// (R5-02: prevents reopening a partially deleted working copy after a
    /// failed `remove_dir_all`).
    pub fn verify_working_copy_intact(&self, source_id: &SourceId) -> Result<(), ServiceError> {
        let active = self.lookup_active(source_id)?;
        let Some(copy_dir) = &active.entry.working_copy_dir else {
            return Ok(());
        };
        if let Some(copy_path) = &active.entry.copy_path {
            let meta = fs::metadata(copy_path).map_err(|err| {
                ServiceError::Io(format!(
                    "working copy main file missing after partial removal ({}): {err}",
                    copy_path.display()
                ))
            })?;
            if meta.len() != active.entry.size_bytes {
                return Err(ServiceError::Io(format!(
                    "working copy main file size mismatch after partial removal ({}: expected {}, got {})",
                    copy_path.display(),
                    active.entry.size_bytes,
                    meta.len()
                )));
            }
        }
        for companion in &active.entry.copied_companions {
            let companion_path = copy_dir.join(companion);
            if !companion_path.is_file() {
                return Err(ServiceError::Io(format!(
                    "working copy companion '{}' missing after partial removal ({})",
                    companion,
                    companion_path.display()
                )));
            }
        }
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
        let state = if rehash {
            active.slot.wait()?
        } else {
            active.slot.snapshot()?
        };
        self.verify_original_with_state(source_id, &active, rehash, state, false)
    }

    fn verify_original_with_state(
        &self,
        source_id: &SourceId,
        active: &ActiveEvidence,
        rehash: bool,
        state: HashState,
        reuse_verified_background_hash: bool,
    ) -> Result<VerifyReport, ServiceError> {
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

        let recorded_sha256 = match state {
            HashState::Ready { sha256 } => Some(sha256),
            _ => None,
        };

        let mut current_sha256 = None;
        let mut hash_matches = None;
        let mut reused_background_hash = false;
        if rehash {
            if reuse_verified_background_hash && ok && recorded_sha256.is_some() {
                // DS-23: the background worker already computed and matched the
                // original and working-copy SHA-256 during intake. When size and
                // mtime are unchanged, reuse that verified digest instead of
                // reading the full original again on close.
                current_sha256 = recorded_sha256.clone();
                hash_matches = Some(true);
                reused_background_hash = true;
            } else {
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
        }

        let mut meta = BTreeMap::new();
        meta.insert("ok".to_string(), ok.to_string());
        meta.insert(
            "rehash".to_string(),
            (rehash && !reused_background_hash).to_string(),
        );
        if reused_background_hash {
            meta.insert("reused_background_hash".to_string(), "true".to_string());
        }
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
    pub fn open_readonly_view(
        &self,
        source_id: &SourceId,
    ) -> Result<ReadOnlyFileView, ServiceError> {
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

    /// Verify the original, release the owner lock, remove any app-owned
    /// working-copy directory (never touching `original_path`), and only then
    /// log `close` and unregister the active source. On working-copy removal
    /// failure the active entry (and re-acquired owner lock) is preserved so
    /// the caller can retry.
    pub fn close_evidence(&self, source_id: &SourceId) -> Result<VerifyReport, ServiceError> {
        let active = self.lookup_active(source_id)?;
        let working_copy_dir = active.entry.working_copy_dir.clone();
        let original_path = active.entry.original_path.clone();

        // DS-23: bound the wait for the background hash worker with a deadline
        // so close can never block indefinitely. On timeout, skip close rehash
        // instead of falling back to an unbounded synchronous hash_file or
        // permanently poisoning `active.hash_cancel` if working-copy removal fails.
        let initial_hash_state = active.slot.snapshot()?;
        let (hash_state, hash_timed_out) = if matches!(
            &initial_hash_state,
            HashState::Pending | HashState::Computing { .. }
        ) {
            match active.slot.wait_timeout(DEFAULT_CLOSE_HASH_WAIT)? {
                Some(state) => (state, false),
                None => (active.slot.snapshot()?, true),
            }
        } else {
            (initial_hash_state, false)
        };
        // Normal close ALWAYS re-reads the original file and verifies SHA-256
        // against the recorded intake digest when the background hash finished
        // in time (only explicit `close_evidence_fast` skips close re-read).
        let mut verify_result =
            self.verify_original_with_state(source_id, &active, !hash_timed_out, hash_state, false);
        if hash_timed_out {
            if let Ok(ref mut report) = verify_result {
                report.warnings.push(
                    "background intake hash timed out during close; close rehash skipped"
                        .to_string(),
                );
            }
        }

        // Temporarily release the OS owner lock before deleting files on Windows,
        // but keep `source_id` registered in `self.active` until removal succeeds.
        drop(active.take_owner_lock());

        if let Some(copy_dir) = working_copy_dir {
            if let Err(err) = remove_working_copy_dir(&copy_dir, &original_path) {
                if copy_dir.exists() {
                    active.restore_owner_lock_from(&copy_dir);
                }
                let mut meta = BTreeMap::new();
                meta.insert("path".to_string(), copy_dir.display().to_string());
                meta.insert("error".to_string(), err.to_string());
                let _ = self
                    .logger
                    .log(Some(source_id.clone()), "close_failed", meta);
                return Err(err);
            }
        }

        // Working copy is gone and the source is being unregistered: now it is
        // safe to signal any still-running background hash worker to stop.
        if hash_timed_out {
            active.hash_cancel.store(true, Ordering::Relaxed);
            let _ = wait_hash_done_bounded(&active.hash_done, CANCELLED_HASH_GRACE_WAIT);
        }

        let mut meta = BTreeMap::new();
        meta.insert("ok".to_string(), verify_result.is_ok().to_string());
        if let Ok(report) = &verify_result {
            meta.insert("verified_ok".to_string(), report.ok.to_string());
        }
        let close_log = self.logger.log(Some(source_id.clone()), "close", meta);
        self.remove_active(source_id);
        drop(active);

        let report = verify_result?;
        close_log?;
        Ok(report)
    }

    /// Lightweight close for ephemeral/timed-out plugin sources (R2-01):
    /// cancels any background hash worker instead of waiting/rehashing,
    /// releases `.owner.lock`, and removes the working copy cleanly. On
    /// removal failure the active entry remains registered for retry.
    pub fn close_evidence_fast(&self, source_id: &SourceId) -> Result<(), ServiceError> {
        self.close_evidence_fast_with_timeout(source_id, Duration::from_secs(2))
    }

    /// Lightweight close with an explicit bounded wait for any cancelled
    /// background hash worker. A zero timeout cancels the worker and skips
    /// waiting entirely, attempting only an immediate best-effort working-copy
    /// removal and preserving the active entry for retry if a handle remains busy.
    pub fn close_evidence_fast_with_timeout(
        &self,
        source_id: &SourceId,
        hash_wait_timeout: Duration,
    ) -> Result<(), ServiceError> {
        let active = self.lookup_active(source_id)?;
        let working_copy_dir = active.entry.working_copy_dir.clone();
        let original_path = active.entry.original_path.clone();
        active.hash_cancel.store(true, Ordering::Relaxed);
        let hash_done = active.hash_done.clone();

        // Wait up to the caller's remaining budget for the cancelled background
        // hash thread to drop its file handle. A zero wait skips waiting and
        // falls back to best-effort cleanup below.
        if !hash_wait_timeout.is_zero() {
            if let Ok(guard) = hash_done.0.lock() {
                let _ = hash_done
                    .1
                    .wait_timeout_while(guard, hash_wait_timeout, |done| !*done);
            }
        }

        // Temporarily release the lock handle without unregistering the source.
        drop(active.take_owner_lock());

        if let Some(copy_dir) = working_copy_dir {
            if let Err(err) = remove_working_copy_dir(&copy_dir, &original_path) {
                if copy_dir.exists() {
                    active.restore_owner_lock_from(&copy_dir);
                }
                let mut meta = BTreeMap::new();
                meta.insert("path".to_string(), copy_dir.display().to_string());
                meta.insert("error".to_string(), err.to_string());
                let _ = self
                    .logger
                    .log(Some(source_id.clone()), "ephemeral_close_failed", meta);
                return Err(err);
            }
        }

        let mut meta = BTreeMap::new();
        meta.insert("fast".to_string(), "true".to_string());
        let _ = self.logger.log(Some(source_id.clone()), "close", meta);
        self.remove_active(source_id);
        drop(active);
        Ok(())
    }
}

fn remove_working_copy_dir(copy_dir: &Path, original_path: &Path) -> Result<(), ServiceError> {
    // Defensive guard: never delete the original evidence or its parent directory.
    let is_original = copy_dir == original_path
        || original_path
            .parent()
            .is_some_and(|parent| parent == copy_dir);
    if is_original || !copy_dir.exists() {
        return Ok(());
    }
    fs::remove_dir_all(copy_dir).map_err(|err| {
        ServiceError::Io(format!(
            "failed to remove working copy directory {} (handle may still be busy): {err}",
            copy_dir.display()
        ))
    })?;
    if let Some(parent) = copy_dir.parent() {
        let _ = fs::remove_file(parent.join(OWNER_LOCK_FILE));
        let _ = fs::remove_file(parent.join(OWNER_LEASE_FILE));
        // Remove empty `<sidecar>/sources/<source_id>` wrapper if empty.
        let _ = fs::remove_dir(parent);
    }
    Ok(())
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
                    let _ = fs::remove_file(parent.join(OWNER_LOCK_FILE));
                    let _ = fs::remove_file(parent.join(OWNER_LEASE_FILE));
                    let _ = fs::remove_dir(parent);
                }
            }
        }
    }
}

fn copy_file_with_deadline(
    source: &Path,
    destination: &Path,
    deadline: Option<Instant>,
) -> Result<u64, ServiceError> {
    if deadline.is_none() {
        return fs::copy(source, destination).map_err(|error| {
            ServiceError::Io(format!(
                "failed to copy {} to {}: {error}",
                source.display(),
                destination.display()
            ))
        });
    }
    let mut reader = File::open(source).map_err(|error| {
        ServiceError::Io(format!(
            "failed to open {} for copy: {error}",
            source.display()
        ))
    })?;
    let mut writer = File::create(destination).map_err(|error| {
        ServiceError::Io(format!(
            "failed to create copy destination {}: {error}",
            destination.display()
        ))
    })?;
    let mut buf = vec![0u8; COPY_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(ServiceError::Cancelled(format!(
                "working copy of {} timed out",
                source.display()
            )));
        }
        let n = reader.read(&mut buf).map_err(|error| {
            ServiceError::Io(format!(
                "failed to read {} during copy: {error}",
                source.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).map_err(|error| {
            ServiceError::Io(format!(
                "failed to write {} during copy: {error}",
                destination.display()
            ))
        })?;
        total = total.saturating_add(n as u64);
    }
    Ok(total)
}

fn mark_hash_done(done: &(Mutex<bool>, Condvar)) {
    if let Ok(mut flag) = done.0.lock() {
        *flag = true;
        done.1.notify_all();
    }
}

fn run_working_copy_hash(
    logger: SessionLogger,
    source_id: SourceId,
    original: &Path,
    copy: &Path,
    slot: &HashSlot,
    cancel: &AtomicBool,
    done: &(Mutex<bool>, Condvar),
) {
    slot.update_progress(0.0);
    match hash_file_cancellable(original, Some(cancel), |progress| {
        slot.update_progress(progress)
    }) {
        Ok(original_sha) => match hash_file_cancellable(copy, Some(cancel), |_| {}) {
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
        },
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
    mark_hash_done(done);
}

fn run_zero_copy_hash(
    logger: SessionLogger,
    source_id: SourceId,
    original: &Path,
    slot: &HashSlot,
    cancel: &AtomicBool,
    done: &(Mutex<bool>, Condvar),
) {
    slot.update_progress(0.0);
    match hash_file_cancellable(original, Some(cancel), |progress| {
        slot.update_progress(progress)
    }) {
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
    mark_hash_done(done);
}

/// Re-exported helper type used in tests and callers inspecting session events.
pub type LoggedEvent = SessionEvent;

#[cfg(test)]
mod tests;
