use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use futileviewer_service::{HashState, OpenMode, ServiceError, SourceId};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

use super::*;

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for hash");
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn write_file(path: &Path, bytes: &[u8]) {
    let mut file = fs::File::create(path).expect("create file");
    file.write_all(bytes).expect("write file");
}

fn mtime_nanos(path: &Path) -> i128 {
    let time = fs::metadata(path)
        .expect("metadata")
        .modified()
        .expect("mtime");
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    }
}

#[test]
fn working_copy_copies_companions_and_verifies() {
    let temp = tempdir().expect("tempdir");
    let original_dir = temp.path().join("evidence");
    let sidecar = temp.path().join("sidecar");
    let custom_copy_root = temp.path().join("custom-copy");
    fs::create_dir_all(&original_dir).expect("create evidence dir");

    let main_path = original_dir.join("sample.db");
    let wal_path = original_dir.join("sample.db-wal");
    let shm_path = original_dir.join("sample.db-shm");
    write_file(&main_path, b"SQLite format 3\0main-database-bytes");
    write_file(&wal_path, b"wal-frame-bytes");
    write_file(&shm_path, b"shm-bytes");

    let main_sha_before = sha256_file(&main_path);
    let wal_sha_before = sha256_file(&wal_path);
    let shm_sha_before = sha256_file(&shm_path);
    let main_mtime_before = mtime_nanos(&main_path);
    let wal_mtime_before = mtime_nanos(&wal_path);
    let shm_mtime_before = mtime_nanos(&shm_path);

    let manager = EvidenceManager::new(Some(sidecar.clone()));
    let prepared = manager
        .open_evidence(
            &main_path,
            OpenMode::WorkingCopy {
                copy_dir: Some(custom_copy_root.to_string_lossy().into_owned()),
            },
        )
        .expect("open evidence");

    let expected_copy_dir = custom_copy_root
        .join(prepared.source_id.as_str())
        .join("copy");
    assert_eq!(
        prepared.working_copy_dir.as_deref(),
        Some(expected_copy_dir.as_path())
    );
    let expected_copy_path = expected_copy_dir.join("sample.db");
    assert_eq!(
        prepared.copy_path.as_deref(),
        Some(expected_copy_path.as_path())
    );
    assert_eq!(prepared.copied_files.len(), 3);
    assert_eq!(prepared.copied_companions.len(), 2);

    let state = manager.wait_hash(&prepared.source_id).expect("wait hash");
    match state {
        HashState::Ready { sha256 } => assert_eq!(sha256, main_sha_before),
        other => panic!("unexpected hash state: {other:?}"),
    }

    let copied_main = expected_copy_dir.join("sample.db");
    let copied_wal = expected_copy_dir.join("sample.db-wal");
    let copied_shm = expected_copy_dir.join("sample.db-shm");
    assert_eq!(sha256_file(&copied_main), main_sha_before);
    assert_eq!(sha256_file(&copied_wal), wal_sha_before);
    assert_eq!(sha256_file(&copied_shm), shm_sha_before);

    assert_eq!(sha256_file(&main_path), main_sha_before);
    assert_eq!(sha256_file(&wal_path), wal_sha_before);
    assert_eq!(sha256_file(&shm_path), shm_sha_before);
    assert_eq!(mtime_nanos(&main_path), main_mtime_before);
    assert_eq!(mtime_nanos(&wal_path), wal_mtime_before);
    assert_eq!(mtime_nanos(&shm_path), shm_mtime_before);

    let report = manager
        .verify_original(&prepared.source_id, true)
        .expect("verify original");
    assert!(report.ok, "verify report should be ok: {report:?}");
    assert!(report.mtime_unchanged);
    assert_eq!(report.hash_matches, Some(true));
    assert_eq!(
        report.recorded_sha256.as_deref(),
        Some(main_sha_before.as_str())
    );
    assert_eq!(
        report.current_sha256.as_deref(),
        Some(main_sha_before.as_str())
    );

    let events = manager
        .logger()
        .read_events(Some(&prepared.source_id))
        .expect("read events");
    let kinds: Vec<&str> = events.iter().map(|event| event.kind.as_str()).collect();
    assert!(kinds.contains(&"open"), "{kinds:?}");
    assert!(kinds.contains(&"copy_verified"), "{kinds:?}");
    assert!(kinds.contains(&"verify"), "{kinds:?}");
    let open_event = events
        .iter()
        .find(|event| event.kind == "open")
        .expect("open event");
    assert_eq!(
        open_event.meta.get("companions").map(String::as_str),
        Some("sample.db-wal,sample.db-shm")
    );
    assert_eq!(
        open_event.meta.get("zero_copy").map(String::as_str),
        Some("false")
    );
}

#[test]
fn modifying_original_is_detected() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");
    let original = temp.path().join("evidence.db");
    write_file(&original, b"original-database-content");
    let original_sha = sha256_file(&original);

    let manager = EvidenceManager::new(Some(sidecar));
    let prepared = manager
        .open_evidence(&original, OpenMode::WorkingCopy { copy_dir: None })
        .expect("open evidence");
    let state = manager.wait_hash(&prepared.source_id).expect("wait hash");
    assert!(matches!(state, HashState::Ready { .. }));

    let first = manager
        .verify_original(&prepared.source_id, false)
        .expect("verify before modification");
    assert!(first.ok, "{first:?}");

    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(&original)
        .expect("open original to tamper");
    file.write_all(b"-tampered").expect("append tamper");
    drop(file);

    let report = manager
        .verify_original(&prepared.source_id, true)
        .expect("verify after modification");
    assert!(!report.ok, "modified original must fail verification");
    assert_eq!(report.hash_matches, Some(false));
    assert_eq!(
        report.recorded_sha256.as_deref(),
        Some(original_sha.as_str())
    );
    let current_sha = sha256_file(&original);
    assert_ne!(original_sha, current_sha);
    assert_eq!(report.current_sha256.as_deref(), Some(current_sha.as_str()));
    assert!(!report.warnings.is_empty());

    let events = manager
        .logger()
        .read_events(Some(&prepared.source_id))
        .expect("read events");
    assert!(events.iter().any(|event| event.kind == "warning"));
}

#[test]
fn zero_copy_creates_no_copy_and_preserves_original() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");
    let original = temp.path().join("readonly.db");
    write_file(&original, b"zero-copy-evidence-bytes");
    let original_sha = sha256_file(&original);
    let original_mtime = mtime_nanos(&original);

    let manager = EvidenceManager::new(Some(sidecar.clone()));
    let prepared = manager
        .open_evidence(&original, OpenMode::ZeroCopyImmutable)
        .expect("open zero copy");

    assert_eq!(prepared.open_path, original);
    assert!(prepared.working_copy_dir.is_none());
    assert!(prepared.copy_path.is_none());
    assert!(prepared.copied_files.is_empty());
    assert!(!sidecar.join("sources").exists());

    let state = manager.wait_hash(&prepared.source_id).expect("wait hash");
    match state {
        HashState::Ready { sha256 } => assert_eq!(sha256, original_sha),
        other => panic!("unexpected hash state: {other:?}"),
    }

    assert_eq!(sha256_file(&original), original_sha);
    assert_eq!(mtime_nanos(&original), original_mtime);

    let report = manager
        .verify_original(&prepared.source_id, true)
        .expect("verify zero copy");
    assert!(report.ok, "{report:?}");
    assert_eq!(report.hash_matches, Some(true));

    let events = manager
        .logger()
        .read_events(Some(&prepared.source_id))
        .expect("read events");
    let open_event = events
        .iter()
        .find(|event| event.kind == "open")
        .expect("open event");
    assert_eq!(
        open_event.meta.get("zero_copy").map(String::as_str),
        Some("true")
    );
    assert!(!events.iter().any(|event| event.kind == "copy_verified"));
}

#[test]
fn session_logger_appends_and_filters_events() {
    let temp = tempdir().expect("tempdir");
    let logger = SessionLogger::new(temp.path());

    assert!(logger.read_events(None).expect("empty read").is_empty());

    let source_a = SourceId::new("src-a");
    let source_b = SourceId::new("src-b");
    let mut meta = BTreeMap::new();
    meta.insert("key".to_string(), "value".to_string());
    logger
        .log(Some(source_a.clone()), "open", meta.clone())
        .expect("log open");
    logger
        .log(Some(source_b.clone()), "close", BTreeMap::new())
        .expect("log close");
    logger.log(None, "app", meta).expect("log app");

    let all = logger.read_events(None).expect("read all");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].source_id.as_ref(), Some(&source_a));
    assert_eq!(all[0].kind, "open");
    assert_eq!(all[0].meta.get("key").map(String::as_str), Some("value"));

    let filtered = logger.read_events(Some(&source_a)).expect("read filtered");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].kind, "open");

    let raw = fs::read_to_string(logger.path()).expect("read jsonl");
    assert_eq!(raw.lines().count(), 3);
    for line in raw.lines() {
        let _: futileviewer_service::SessionEvent =
            serde_json::from_str(line).expect("valid jsonl");
    }
}

#[test]
fn close_verifies_logs_and_removes_active_source() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");
    let original = temp.path().join("close.db");
    write_file(&original, b"content-for-close");
    let original_sha = sha256_file(&original);

    let manager = EvidenceManager::new(Some(sidecar));
    assert_eq!(manager.copy_warn_threshold_bytes, 2 * 1024 * 1024 * 1024);
    let prepared = manager
        .open_evidence(&original, OpenMode::WorkingCopy { copy_dir: None })
        .expect("open evidence");
    manager.wait_hash(&prepared.source_id).expect("wait hash");

    let report = manager
        .close_evidence(&prepared.source_id)
        .expect("close evidence");
    assert!(report.ok, "{report:?}");
    assert_eq!(report.hash_matches, Some(true));
    assert_eq!(
        report.recorded_sha256.as_deref(),
        Some(original_sha.as_str())
    );

    assert!(matches!(
        manager.hash_status(&prepared.source_id),
        Err(ServiceError::NotFound(_))
    ));

    let events = manager
        .logger()
        .read_events(Some(&prepared.source_id))
        .expect("read events");
    let kinds: Vec<&str> = events.iter().map(|event| event.kind.as_str()).collect();
    assert!(kinds.contains(&"verify"), "{kinds:?}");
    assert!(kinds.contains(&"close"), "{kinds:?}");
}

#[test]
fn journal_companion_is_copied_when_present() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");
    let original = temp.path().join("rollback.db");
    let journal = temp.path().join("rollback.db-journal");
    write_file(&original, b"main-bytes");
    write_file(&journal, b"journal-bytes");

    let manager = EvidenceManager::new(Some(sidecar));
    let prepared = manager
        .open_evidence(&original, OpenMode::WorkingCopy { copy_dir: None })
        .expect("open evidence");
    assert_eq!(
        prepared.copied_companions,
        vec!["rollback.db-journal".to_string()]
    );
    let copy_dir = prepared.working_copy_dir.as_ref().expect("copy dir");
    assert_eq!(
        sha256_file(&copy_dir.join("rollback.db-journal")),
        sha256_file(&journal)
    );
    manager.wait_hash(&prepared.source_id).expect("wait hash");
}

#[test]
fn v2_01_second_manager_does_not_delete_live_working_copy() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");
    let original = temp.path().join("live.db");
    write_file(&original, b"SQLite format 3\0live-instance-data");

    let manager_a = EvidenceManager::new(Some(sidecar.clone()));
    let prepared_a = manager_a
        .open_evidence(&original, OpenMode::WorkingCopy { copy_dir: None })
        .expect("open in manager A");
    manager_a
        .wait_hash(&prepared_a.source_id)
        .expect("wait hash A");

    let copy_path_a = prepared_a.copy_path.clone().expect("copy path A");
    assert!(copy_path_a.is_file());

    // Constructing a second manager on the same sidecar root must NOT remove A's working copy.
    {
        let manager_b = EvidenceManager::new(Some(sidecar.clone()));
        assert_eq!(manager_b.cleanup_orphan_working_copies(), 0);
        assert!(
            copy_path_a.is_file(),
            "manager B deleted manager A's working copy"
        );
        assert_eq!(
            fs::read(&copy_path_a).unwrap(),
            b"SQLite format 3\0live-instance-data"
        );
    }

    // After manager B drops, manager A's working copy must still be readable and intact.
    assert!(copy_path_a.is_file());
    let view = manager_a
        .open_readonly_view(&prepared_a.source_id)
        .expect("readonly view on A");
    assert_eq!(
        view.len(),
        b"SQLite format 3\0live-instance-data".len() as u64
    );

    let report = manager_a
        .close_evidence(&prepared_a.source_id)
        .expect("close A");
    assert!(report.ok);
    assert!(!copy_path_a.exists());
}

#[test]
fn v2_01_reclaims_stale_orphan_and_preserves_custom_copy_dir() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");
    let custom_copy_root = temp.path().join("custom-copy");
    let original = temp.path().join("custom.db");
    write_file(&original, b"custom-copy-bytes");

    // 1. Simulate a crashed local instance residue (dead instance_id in .owner.json).
    let stale_wrapper = sidecar.join("sources").join("src-crashed-dead-instance");
    let stale_copy = stale_wrapper.join("copy");
    fs::create_dir_all(&stale_copy).unwrap();
    write_file(&stale_copy.join("abandoned.db"), b"stale");
    write_file(
        &stale_wrapper.join(".owner.json"),
        format!(
            r#"{{"pid":{},"instance_id":"inst-dead-999","created_at_unix_secs":1}}"#,
            std::process::id()
        )
        .as_bytes(),
    );

    // 2. Simulate an expired cross-process residue (old created_at_unix_secs).
    let expired_wrapper = sidecar.join("sources").join("src-expired-remote");
    let expired_copy = expired_wrapper.join("copy");
    fs::create_dir_all(&expired_copy).unwrap();
    write_file(&expired_copy.join("old.db"), b"old");
    write_file(
        &expired_wrapper.join(".owner.json"),
        br#"{"pid":99999999,"instance_id":"inst-remote-1","created_at_unix_secs":1}"#,
    );

    // 3. Create a custom copy_dir outside sidecar_root.
    let manager_custom = EvidenceManager::new(Some(sidecar.clone()));
    // Stale + expired should have been reclaimed on startup.
    assert!(
        !stale_copy.exists(),
        "dead local orphan should be reclaimed"
    );
    assert!(
        !expired_copy.exists(),
        "expired remote orphan should be reclaimed"
    );

    let prepared_custom = manager_custom
        .open_evidence(
            &original,
            OpenMode::WorkingCopy {
                copy_dir: Some(custom_copy_root.to_string_lossy().into_owned()),
            },
        )
        .expect("open custom copy dir");
    let custom_copy_file = prepared_custom.copy_path.clone().expect("custom copy file");
    assert!(custom_copy_file.is_file());

    // Another manager scanning sidecar_root must never touch custom_copy_root.
    let manager_other = EvidenceManager::new(Some(sidecar));
    assert_eq!(manager_other.cleanup_orphan_working_copies(), 0);
    assert!(custom_copy_file.is_file());
    manager_custom
        .close_evidence(&prepared_custom.source_id)
        .expect("close custom");
}

#[test]
fn v3_01_live_external_process_or_held_lock_is_never_reclaimed_even_after_24h() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");

    // 1. Directory with held `.owner.lock` and very old created_at (>24h ago).
    let locked_wrapper = sidecar.join("sources").join("src-held-lock-old");
    let locked_copy = locked_wrapper.join("copy");
    fs::create_dir_all(&locked_copy).unwrap();
    write_file(&locked_copy.join("active.db"), b"still-in-use");
    write_file(
        &locked_wrapper.join(".owner.json"),
        br#"{"pid":99999999,"instance_id":"inst-ext-lock","created_at_unix_secs":1}"#,
    );
    let held_lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(locked_wrapper.join(".owner.lock"))
        .unwrap();
    held_lock
        .try_lock()
        .expect("acquire simulated external lock");

    // 2. Directory owned by a REAL live external child process with created_at > 24h ago (no lock file).
    let mut child = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "ping -n 10 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn live child")
    } else {
        std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .expect("spawn live child")
    };
    let live_pid = child.id();
    let live_ext_wrapper = sidecar.join("sources").join("src-live-ext-pid-old");
    let live_ext_copy = live_ext_wrapper.join("copy");
    fs::create_dir_all(&live_ext_copy).unwrap();
    write_file(&live_ext_copy.join("ext.db"), b"external-live-process");
    write_file(
        &live_ext_wrapper.join(".owner.json"),
        format!(r#"{{"pid":{live_pid},"instance_id":"inst-ext-live","created_at_unix_secs":1}}"#)
            .as_bytes(),
    );

    // Constructing a new EvidenceManager must reclaim NEITHER directory.
    let manager = EvidenceManager::new(Some(sidecar.clone()));
    assert_eq!(manager.cleanup_orphan_working_copies(), 0);
    assert!(
        locked_copy.join("active.db").is_file(),
        "held lock dir must NOT be reclaimed even when >24h old"
    );
    assert!(
        live_ext_copy.join("ext.db").is_file(),
        "live external PID dir must NOT be reclaimed even when >24h old"
    );

    // Now release the lock and kill/reap the external child process -> both become reclaimable.
    drop(held_lock);
    let _ = child.kill();
    let _ = child.wait();

    let reclaimed = manager.cleanup_orphan_working_copies();
    assert_eq!(
        reclaimed, 2,
        "both dead/unlocked stale dirs should now be reclaimed"
    );
    assert!(!locked_copy.exists());
    assert!(!live_ext_copy.exists());
}

#[test]
fn v3_05_open_evidence_with_expired_deadline_fails_fast_without_residue() {
    let temp = tempdir().expect("tempdir");
    let sidecar = temp.path().join("sidecar");
    let original = temp.path().join("big.db");
    write_file(&original, b"SQLite format 3\0payload");

    let manager = EvidenceManager::new(Some(sidecar.clone()));
    let expired = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let err = manager
        .open_evidence_with_deadline(
            &original,
            OpenMode::WorkingCopy { copy_dir: None },
            Some(expired),
        )
        .unwrap_err();
    assert!(matches!(err, ServiceError::Cancelled(_)), "got: {err:?}");
    let sources_dir = sidecar.join("sources");
    if sources_dir.exists() {
        assert_eq!(fs::read_dir(&sources_dir).unwrap().count(), 0);
    }
}
