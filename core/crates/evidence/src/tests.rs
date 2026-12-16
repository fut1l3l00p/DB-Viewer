use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::time::UNIX_EPOCH;

use forensic_db_service::{HashState, OpenMode, ServiceError, SourceId};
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
        let _: forensic_db_service::SessionEvent = serde_json::from_str(line).expect("valid jsonl");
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
