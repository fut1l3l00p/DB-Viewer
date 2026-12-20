use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

type AnyResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FileSnapshot {
    pub size_bytes: u64,
    pub sha256: String,
    pub mtime_unix_nanos: u64,
}

#[derive(Debug, Serialize)]
pub struct FileDiff {
    pub name: String,
    pub created: bool,
    pub removed: bool,
    pub sha256_changed: bool,
    pub mtime_changed: bool,
    pub size_changed: bool,
    pub before: Option<FileSnapshot>,
    pub after: Option<FileSnapshot>,
}

#[derive(Debug, Serialize)]
pub struct RawCaseResult {
    pub case: String,
    pub description: String,
    pub files_staged: Vec<String>,
    pub open_ok: bool,
    pub open_error: Option<String>,
    pub query_attempted: bool,
    pub query_ok: bool,
    pub query_error: Option<String>,
    pub row_count: Option<i64>,
    pub files_before: BTreeMap<String, FileSnapshot>,
    pub files_after: BTreeMap<String, FileSnapshot>,
    pub new_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub changed_files: Vec<String>,
    pub file_diffs: Vec<FileDiff>,
    pub any_new_file_created: bool,
    pub any_file_changed: bool,
}

#[derive(Debug, Serialize)]
pub struct ProgressCancelResult {
    pub recursive_steps: u64,
    pub progress_interval_ops: i32,
    pub aborted: bool,
    pub error: Option<String>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct InterruptCancelResult {
    pub requested_delay_ms: u64,
    pub recursive_steps: u64,
    pub completed_normally: bool,
    pub result_if_completed: Option<i64>,
    pub error: Option<String>,
    pub query_elapsed_ms: f64,
    pub query_start_to_interrupt_ms: Option<f64>,
    pub interrupt_call_duration_ms: f64,
    pub interrupt_to_error_latency_ms: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct HardeningResult {
    pub staged_any_file_changed: bool,
    pub query_only_set: bool,
    pub query_only_value: Option<i64>,
    pub create_table_failed: bool,
    pub create_table_error: Option<String>,
    pub trusted_schema_set: bool,
    pub trusted_schema_value: Option<i64>,
    pub defensive_set_result: Option<bool>,
    pub defensive_config_value: Option<bool>,
    pub load_extension_blocked: bool,
    pub load_extension_error: Option<String>,
    pub authorizer_select_ok: bool,
    pub authorizer_select_count: Option<i64>,
    pub authorizer_select_error: Option<String>,
    pub authorizer_attach_rejected: bool,
    pub authorizer_attach_error: Option<String>,
    pub cancellation_progress_handler: ProgressCancelResult,
    pub cancellation_interrupt_handle: InterruptCancelResult,
}

#[derive(Debug, Serialize)]
pub struct Spike1Results {
    pub case_a_ro_full_group: RawCaseResult,
    pub case_b_ro_db_and_wal_no_shm: RawCaseResult,
    pub case_c_ro_main_only: RawCaseResult,
    pub case_d_uri_immutable_with_wal: RawCaseResult,
    pub case_e_hardening: HardeningResult,
}

fn duration_ms(d: Duration) -> f64 {
    ((d.as_secs_f64() * 1000.0) * 1_000_000.0).round() / 1_000_000.0
}

fn sha256_file(path: &Path) -> AnyResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn snapshot_file(path: &Path) -> AnyResult<FileSnapshot> {
    let metadata = fs::metadata(path)?;
    let modified = metadata.modified()?;
    let nanos = modified
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mtime_unix_nanos = u64::try_from(nanos).unwrap_or(u64::MAX);
    Ok(FileSnapshot {
        size_bytes: metadata.len(),
        sha256: sha256_file(path)?,
        mtime_unix_nanos,
    })
}

fn snapshot_dir(dir: &Path) -> AnyResult<BTreeMap<String, FileSnapshot>> {
    let mut snapshots = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            snapshots.insert(name, snapshot_file(&path)?);
        }
    }
    Ok(snapshots)
}

fn stage_copy(fixture_dir: &Path, files: &[&str]) -> AnyResult<(TempDir, PathBuf, Vec<String>)> {
    let temp = tempfile::tempdir()?;
    let mut staged = Vec::new();
    for name in files {
        let src = fixture_dir.join(name);
        if !src.is_file() {
            return Err(format!("missing fixture file: {}", src.display()).into());
        }
        fs::copy(&src, temp.path().join(name))?;
        staged.push((*name).to_string());
    }
    let db_path = temp.path().join("wal_test.db");
    Ok((temp, db_path, staged))
}

fn sqlite_immutable_uri(db_path: &Path) -> String {
    let forward = db_path.to_string_lossy().replace('\\', "/");
    if forward.starts_with('/') {
        format!("file://{}?immutable=1", forward)
    } else {
        format!("file:///{}?immutable=1", forward)
    }
}

fn run_raw_case<F>(
    fixture_dir: &Path,
    case: &str,
    description: &str,
    files: &[&str],
    opener: F,
) -> AnyResult<RawCaseResult>
where
    F: FnOnce(&Path) -> rusqlite::Result<Connection>,
{
    let (temp, db_path, staged) = stage_copy(fixture_dir, files)?;
    let files_before = snapshot_dir(temp.path())?;

    let mut open_ok = false;
    let mut open_error = None;
    let mut query_attempted = false;
    let mut query_ok = false;
    let mut query_error = None;
    let mut row_count = None;

    match opener(&db_path) {
        Ok(conn) => {
            open_ok = true;
            query_attempted = true;
            match conn.query_row("SELECT COUNT(*) FROM events", [], |row| {
                row.get::<_, i64>(0)
            }) {
                Ok(count) => {
                    query_ok = true;
                    row_count = Some(count);
                }
                Err(err) => {
                    query_error = Some(err.to_string());
                }
            }
            drop(conn);
        }
        Err(err) => {
            open_error = Some(err.to_string());
        }
    }

    let files_after = snapshot_dir(temp.path())?;
    let all_names: BTreeSet<String> = files_before
        .keys()
        .chain(files_after.keys())
        .cloned()
        .collect();
    let mut file_diffs = Vec::new();
    let mut changed_files = Vec::new();
    let mut new_files = Vec::new();
    let mut removed_files = Vec::new();

    for name in all_names {
        let before = files_before.get(&name).cloned();
        let after = files_after.get(&name).cloned();
        let created = before.is_none() && after.is_some();
        let removed = before.is_some() && after.is_none();
        if created {
            new_files.push(name.clone());
        }
        if removed {
            removed_files.push(name.clone());
        }
        let (sha256_changed, mtime_changed, size_changed) = match (&before, &after) {
            (Some(b), Some(a)) => (
                b.sha256 != a.sha256,
                b.mtime_unix_nanos != a.mtime_unix_nanos,
                b.size_bytes != a.size_bytes,
            ),
            _ => (false, false, false),
        };
        let changed = created || removed || sha256_changed || mtime_changed || size_changed;
        if changed {
            changed_files.push(name.clone());
        }
        file_diffs.push(FileDiff {
            name,
            created,
            removed,
            sha256_changed,
            mtime_changed,
            size_changed,
            before,
            after,
        });
    }

    let any_new_file_created = !new_files.is_empty();
    let any_file_changed = !changed_files.is_empty();

    Ok(RawCaseResult {
        case: case.to_string(),
        description: description.to_string(),
        files_staged: staged,
        open_ok,
        open_error,
        query_attempted,
        query_ok,
        query_error,
        row_count,
        files_before,
        files_after,
        new_files,
        removed_files,
        changed_files,
        file_diffs,
        any_new_file_created,
        any_file_changed,
    })
}

fn apply_common_hardening(
    conn: &Connection,
) -> rusqlite::Result<(bool, bool, Option<bool>, Option<bool>)> {
    let query_only_set = conn.execute_batch("PRAGMA query_only = ON;").is_ok();
    let trusted_schema_set = conn.execute_batch("PRAGMA trusted_schema = OFF;").is_ok();
    let defensive_set_result = conn
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .ok();
    let defensive_config_value = conn.db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE).ok();
    Ok((
        query_only_set,
        trusted_schema_set,
        defensive_set_result,
        defensive_config_value,
    ))
}

fn install_read_only_authorizer(conn: &mut Connection) {
    let _ = conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Read { .. }
        | AuthAction::Select
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma {
            pragma_name:
                "table_info"
                | "table_xinfo"
                | "index_list"
                | "index_info"
                | "index_xinfo"
                | "database_list"
                | "compile_options"
                | "journal_mode"
                | "page_count"
                | "page_size"
                | "encoding"
                | "schema_version"
                | "user_version"
                | "application_id"
                | "freelist_count"
                | "foreign_key_list"
                | "foreign_key_check"
                | "integrity_check"
                | "quick_check",
            pragma_value: None,
        } => Authorization::Allow,
        _ => Authorization::Deny,
    }));
}

fn run_progress_cancellation(fixture_dir: &Path) -> AnyResult<ProgressCancelResult> {
    let (temp, db_path, _) = stage_copy(
        fixture_dir,
        &["wal_test.db", "wal_test.db-wal", "wal_test.db-shm"],
    )?;
    let mut conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    apply_common_hardening(&conn)?;

    let _ = conn.progress_handler(1000, Some(|| true));
    let sql = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 10000000) SELECT sum(x) FROM cnt";
    let started = Instant::now();
    let result = conn.query_row(sql, [], |row| row.get::<_, i64>(0));
    let elapsed = started.elapsed();

    let (aborted, error) = match result {
        Ok(_) => (false, None),
        Err(err) => (true, Some(err.to_string())),
    };
    drop(conn);
    drop(temp);

    Ok(ProgressCancelResult {
        recursive_steps: 10_000_000,
        progress_interval_ops: 1000,
        aborted,
        error,
        elapsed_ms: duration_ms(elapsed),
    })
}

fn run_interrupt_cancellation(fixture_dir: &Path) -> AnyResult<InterruptCancelResult> {
    let (temp, db_path, _) = stage_copy(
        fixture_dir,
        &["wal_test.db", "wal_test.db-wal", "wal_test.db-shm"],
    )?;
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    apply_common_hardening(&conn)?;

    let handle = conn.get_interrupt_handle();
    let (tx, rx) = mpsc::channel::<(Instant, Instant)>();
    let bg = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        let call_start = Instant::now();
        handle.interrupt();
        let call_end = Instant::now();
        let _ = tx.send((call_start, call_end));
    });

    let sql = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 100000000) SELECT sum(x) FROM cnt";
    let query_start = Instant::now();
    let result = conn.query_row(sql, [], |row| row.get::<_, i64>(0));
    let query_error_time = Instant::now();
    let query_elapsed = query_error_time.duration_since(query_start);

    let (call_start, call_end) = rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or((query_error_time, query_error_time));
    let _ = bg.join();

    let (completed_normally, result_if_completed, error) = match result {
        Ok(value) => (true, Some(value), None),
        Err(err) => (false, None, Some(err.to_string())),
    };
    let query_start_to_interrupt_ms = call_start
        .checked_duration_since(query_start)
        .map(duration_ms);
    let interrupt_to_error_latency_ms = query_error_time
        .checked_duration_since(call_start)
        .map(duration_ms);
    let interrupt_call_duration_ms = call_end
        .checked_duration_since(call_start)
        .map(duration_ms)
        .unwrap_or(0.0);

    drop(conn);
    drop(temp);

    Ok(InterruptCancelResult {
        requested_delay_ms: 50,
        recursive_steps: 100_000_000,
        completed_normally,
        result_if_completed,
        error,
        query_elapsed_ms: duration_ms(query_elapsed),
        query_start_to_interrupt_ms,
        interrupt_call_duration_ms,
        interrupt_to_error_latency_ms,
    })
}

fn run_hardening(fixture_dir: &Path) -> AnyResult<HardeningResult> {
    let (temp, db_path, _) = stage_copy(
        fixture_dir,
        &["wal_test.db", "wal_test.db-wal", "wal_test.db-shm"],
    )?;
    let before = snapshot_dir(temp.path())?;
    let mut conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;

    // 1) PRAGMA query_only = ON
    let query_only_set = conn.execute_batch("PRAGMA query_only = ON;").is_ok();
    let query_only_value = conn
        .query_row("PRAGMA query_only", [], |row| row.get::<_, i64>(0))
        .ok();
    let create_result = conn.execute("CREATE TABLE t(x INT)", []);
    let (create_table_failed, create_table_error) = match create_result {
        Ok(_) => (false, None),
        Err(err) => (true, Some(err.to_string())),
    };

    // 2) PRAGMA trusted_schema = OFF
    let trusted_schema_set = conn.execute_batch("PRAGMA trusted_schema = OFF;").is_ok();
    let trusted_schema_value = conn
        .query_row("PRAGMA trusted_schema", [], |row| row.get::<_, i64>(0))
        .ok();

    // 3) SQLITE_DBCONFIG_DEFENSIVE = 1
    let defensive_set_result = conn
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .ok();
    let defensive_config_value = conn.db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE).ok();

    // 4) load_extension disabled
    let load_ext_result = conn.query_row("SELECT load_extension('nonexistent')", [], |row| {
        row.get::<_, Option<String>>(0)
    });
    let (load_extension_blocked, load_extension_error) = match load_ext_result {
        Ok(_) => (false, None),
        Err(err) => (true, Some(err.to_string())),
    };

    // 5) read-only authorizer
    install_read_only_authorizer(&mut conn);
    let select_result = conn.query_row("SELECT COUNT(*) FROM events", [], |row| {
        row.get::<_, i64>(0)
    });
    let (authorizer_select_ok, authorizer_select_count, authorizer_select_error) =
        match select_result {
            Ok(count) => (true, Some(count), None),
            Err(err) => (false, None, Some(err.to_string())),
        };
    let attach_result = conn.execute("ATTACH DATABASE ':memory:' AS aux", []);
    let (authorizer_attach_rejected, authorizer_attach_error) = match attach_result {
        Ok(_) => (false, None),
        Err(err) => (true, Some(err.to_string())),
    };
    drop(conn);

    let after = snapshot_dir(temp.path())?;
    let staged_any_file_changed = before != after;
    drop(temp);

    let cancellation_progress_handler = run_progress_cancellation(fixture_dir)?;
    let cancellation_interrupt_handle = run_interrupt_cancellation(fixture_dir)?;

    Ok(HardeningResult {
        staged_any_file_changed,
        query_only_set,
        query_only_value,
        create_table_failed,
        create_table_error,
        trusted_schema_set,
        trusted_schema_value,
        defensive_set_result,
        defensive_config_value,
        load_extension_blocked,
        load_extension_error,
        authorizer_select_ok,
        authorizer_select_count,
        authorizer_select_error,
        authorizer_attach_rejected,
        authorizer_attach_error,
        cancellation_progress_handler,
        cancellation_interrupt_handle,
    })
}

pub fn run(fixture_dir: &Path) -> AnyResult<Spike1Results> {
    let case_a = run_raw_case(
        fixture_dir,
        "ro_full_group",
        "Copy db + -wal + -shm; open with SQLITE_OPEN_READ_ONLY",
        &["wal_test.db", "wal_test.db-wal", "wal_test.db-shm"],
        |db| Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY),
    )?;

    let case_b = run_raw_case(
        fixture_dir,
        "ro_db_and_wal_no_shm",
        "Copy db + -wal only (no -shm); open with SQLITE_OPEN_READ_ONLY",
        &["wal_test.db", "wal_test.db-wal"],
        |db| Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY),
    )?;

    let case_c = run_raw_case(
        fixture_dir,
        "ro_main_only",
        "Copy db only (no -wal, no -shm); open with SQLITE_OPEN_READ_ONLY",
        &["wal_test.db"],
        |db| Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY),
    )?;

    let case_d = run_raw_case(
        fixture_dir,
        "uri_immutable_with_wal",
        "Copy db + -wal + -shm; open with file:<forward-slash-path>?immutable=1 and READ_ONLY | URI",
        &["wal_test.db", "wal_test.db-wal", "wal_test.db-shm"],
        |db| {
            let uri = sqlite_immutable_uri(db);
            Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
        },
    )?;

    let case_e = run_hardening(fixture_dir)?;

    Ok(Spike1Results {
        case_a_ro_full_group: case_a,
        case_b_ro_db_and_wal_no_shm: case_b,
        case_c_ro_main_only: case_c,
        case_d_uri_immutable_with_wal: case_d,
        case_e_hardening: case_e,
    })
}
