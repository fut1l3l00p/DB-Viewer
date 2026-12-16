use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use forensic_db_core::CoreService;
use forensic_db_service::{
    CellValue, DatasetId, DatasetKind, HashState, OpenMode, QueryRequest, RawTarget, Service,
    ViewMode,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

struct FileStamp {
    sha256: String,
    mtime: SystemTime,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn sha256_file(path: &Path) -> String {
    let mut file = File::open(path).expect("open file for hashing");
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = file.read(&mut buffer).expect("read file for hashing");
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    encode_hex(&hasher.finalize())
}

fn stamp(path: &Path) -> FileStamp {
    let mtime = fs::metadata(path)
        .expect("stat file")
        .modified()
        .expect("file mtime");
    FileStamp {
        sha256: sha256_file(path),
        mtime,
    }
}

fn assert_unchanged(path: &Path, before: &FileStamp) {
    let after = stamp(path);
    assert_eq!(
        after.sha256,
        before.sha256,
        "original SHA-256 changed for {}",
        path.display()
    );
    assert_eq!(
        after.mtime,
        before.mtime,
        "original mtime changed for {}",
        path.display()
    );
}

fn setup_wal_db(dir: &Path, file_name: &str) -> (PathBuf, Connection) {
    let path = dir.join(file_name);
    let writer = Connection::open(&path).expect("open writer");
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL; \
             PRAGMA wal_autocheckpoint = 0; \
             CREATE TABLE events (id INTEGER PRIMARY KEY, name TEXT NOT NULL, payload BLOB);",
        )
        .expect("setup wal database");
    for index in 0..10 {
        writer
            .execute(
                "INSERT INTO events (name, payload) VALUES (?1, ?2)",
                params![format!("main-{index}"), vec![0xAAu8; 16]],
            )
            .expect("insert main row");
    }
    writer
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .expect("checkpoint main rows");
    for index in 0..5 {
        writer
            .execute(
                "INSERT INTO events (name, payload) VALUES (?1, ?2)",
                params![format!("wal-{index}"), vec![0xBBu8; 16]],
            )
            .expect("insert wal row");
    }
    (path, writer)
}

fn work_dir_string(dir: &Path) -> String {
    dir.to_string_lossy().into_owned()
}

fn open_working_copy(
    service: &CoreService,
    path: &Path,
    work_dir: &Path,
) -> forensic_db_service::SourceInfo {
    service
        .open(
            &path.to_string_lossy(),
            OpenMode::WorkingCopy {
                copy_dir: Some(work_dir_string(work_dir)),
            },
        )
        .expect("open working copy")
}

#[test]
fn working_copy_read_only_proof_across_views() {
    let temp = tempdir().expect("tempdir");
    let (db_path, writer) = setup_wal_db(temp.path(), "wal_test.db");
    let wal_path = temp.path().join("wal_test.db-wal");
    let shm_path = temp.path().join("wal_test.db-shm");
    assert!(wal_path.is_file(), "self-generated WAL must exist");
    assert!(shm_path.is_file(), "self-generated SHM must exist");

    let db_before = stamp(&db_path);
    let wal_before = stamp(&wal_path);
    let shm_before = stamp(&shm_path);

    let work_dir = temp.path().join("work");
    let service = CoreService::new(Some(work_dir.clone())).expect("create service");
    let info = open_working_copy(&service, &db_path, &work_dir);
    assert_eq!(info.format, "sqlite");
    assert!(info.read_only);
    assert_eq!(info.view_mode, ViewMode::MainWithWal);
    assert!(info.working_copy_dir.is_some());

    let hash = service.wait_hash(&info.id).expect("wait hash");
    match hash {
        HashState::Ready { sha256 } => assert_eq!(sha256, db_before.sha256),
        other => panic!("unexpected hash state: {other:?}"),
    }

    let datasets = service.list_datasets(&info.id).expect("list datasets");
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0].id.as_str(), "events");
    assert_eq!(datasets[0].kind, DatasetKind::Table);

    let events_id = DatasetId::new("events");
    let schema = service.schema(&info.id, &events_id).expect("schema");
    assert!(schema.fields.iter().any(|field| field.name == "name"));
    let fields = service
        .filter_fields(&info.id, &events_id)
        .expect("filter fields");
    assert_eq!(fields.len(), schema.fields.len());

    let query_wal = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: events_id.clone(),
            filter: None,
            sort: Vec::new(),
            page_size: Some(100),
            tz_offset_secs: None,
        })
        .expect("query main+wal");
    let count_wal = service.count(&query_wal).expect("count main+wal");
    assert_eq!(count_wal.exact, Some(15));
    assert!(count_wal.is_exact);
    let page_wal = service
        .fetch(&query_wal, None, 100)
        .expect("fetch main+wal");
    assert_eq!(page_wal.rows.len(), 15);

    let header = service
        .raw_read(&RawTarget::SourceMain(info.id.clone()), 0, 16)
        .expect("raw header");
    assert_eq!(header, b"SQLite format 3\0");
    assert!(
        service
            .raw_size(&RawTarget::SourceMain(info.id.clone()))
            .expect("main size")
            > 0
    );
    assert!(
        service
            .raw_size(&RawTarget::SourceWal(info.id.clone()))
            .expect("wal size")
            > 0
    );

    let updated = service
        .set_view_mode(&info.id, ViewMode::MainOnly)
        .expect("switch view mode");
    assert_eq!(updated.view_mode, ViewMode::MainOnly);
    let query_main = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: events_id,
            filter: None,
            sort: Vec::new(),
            page_size: Some(100),
            tz_offset_secs: None,
        })
        .expect("query main-only");
    let count_main = service.count(&query_main).expect("count main-only");
    assert_eq!(count_main.exact, Some(10));
    let page_main = service
        .fetch(&query_main, None, 100)
        .expect("fetch main-only");
    assert_eq!(page_main.rows.len(), 10);

    let blob_id = page_main
        .rows
        .iter()
        .flat_map(|row| row.values.iter())
        .find_map(|value| match value {
            CellValue::BlobRef { id, .. } => Some(id.clone()),
            _ => None,
        })
        .expect("payload blob ref");
    assert_eq!(
        service
            .raw_size(&RawTarget::Blob(blob_id.clone()))
            .expect("blob size"),
        16
    );
    assert_eq!(
        service
            .raw_read(&RawTarget::Blob(blob_id), 0, 4)
            .expect("blob read"),
        vec![0xAA; 4]
    );

    service.close(&info.id).expect("close");
    assert!(service.list_sources().expect("list sources").is_empty());

    assert_unchanged(&db_path, &db_before);
    assert_unchanged(&wal_path, &wal_before);
    assert_unchanged(&shm_path, &shm_before);

    let events = service.session_log(Some(&info.id)).expect("session log");
    assert!(events.iter().any(|event| event.kind == "close"));
    assert!(events.iter().any(|event| event.kind == "view_mode"));

    drop(writer);
}

#[test]
fn binary_plist_open_tree_and_rows() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("info.plist");
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "name".to_string(),
        plist::Value::String("hello".to_string()),
    );
    dict.insert("count".to_string(), plist::Value::Integer(42.into()));
    plist::Value::Dictionary(dict)
        .to_file_binary(&path)
        .expect("write binary plist");
    let raw = fs::read(&path).expect("read plist bytes");
    assert!(raw.starts_with(b"bplist"));
    let before = stamp(&path);

    let work_dir = temp.path().join("work");
    let service = CoreService::new(Some(work_dir.clone())).expect("create service");
    let info = open_working_copy(&service, &path, &work_dir);
    assert_eq!(info.format, "plist");

    let datasets = service.list_datasets(&info.id).expect("list datasets");
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0].kind, DatasetKind::PlistRoot);
    let dataset_id = datasets[0].id.clone();

    let tree = service.get_tree(&info.id, &dataset_id).expect("get tree");
    assert_eq!(tree.value_type, "Dictionary");
    assert!(tree
        .children
        .iter()
        .any(|child| child.key == "name" && child.display_value == "hello"));

    let schema = service.schema(&info.id, &dataset_id).expect("plist schema");
    assert_eq!(schema.fields.len(), 3);

    let query_id = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: dataset_id.clone(),
            filter: None,
            sort: Vec::new(),
            page_size: Some(2),
            tz_offset_secs: None,
        })
        .expect("query plist");
    let count = service.count(&query_id).expect("count plist");
    assert_eq!(count.exact, Some(3));

    let first_page = service
        .fetch(&query_id, None, 2)
        .expect("fetch plist page 1");
    assert_eq!(first_page.rows.len(), 2);
    assert!(first_page.has_more);
    let cursor = first_page.next_cursor.clone().expect("next cursor");
    assert!(first_page.rows.iter().any(|row| row
        .values
        .iter()
        .any(|value| matches!(value, CellValue::Text(text) if text.starts_with('/')))));

    let second_page = service
        .fetch(&query_id, Some(cursor), 2)
        .expect("fetch plist page 2");
    assert_eq!(second_page.rows.len(), 1);
    assert!(!second_page.has_more);
    assert!(second_page.next_cursor.is_none());

    service.close(&info.id).expect("close");
    assert_unchanged(&path, &before);
}

#[test]
fn unknown_binary_falls_back_to_raw_hex() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("evidence.bin");
    let bytes: Vec<u8> = (0..=255u8).chain([0u8, 1, 2, 3]).collect();
    fs::write(&path, &bytes).expect("write raw fixture");
    let before = stamp(&path);

    let work_dir = temp.path().join("work");
    let service = CoreService::new(Some(work_dir.clone())).expect("create service");
    let info = open_working_copy(&service, &path, &work_dir);
    assert_eq!(info.format, "raw");

    let datasets = service.list_datasets(&info.id).expect("list datasets");
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0].id.as_str(), "raw");
    assert_eq!(datasets[0].kind, DatasetKind::RawHex);

    let target = RawTarget::SourceMain(info.id.clone());
    assert_eq!(
        service.raw_size(&target).expect("raw size"),
        bytes.len() as u64
    );
    let read_back = service.raw_read(&target, 0, 1024).expect("raw read");
    assert_eq!(read_back, bytes);
    let tail = service.raw_read(&target, 250, 100).expect("raw tail read");
    assert_eq!(tail, bytes[250..]);

    service.close(&info.id).expect("close");
    assert_unchanged(&path, &before);
}

#[test]
fn zero_copy_immutable_opens_wal_db_in_main_only_without_copy() {
    let temp = tempdir().expect("tempdir");
    let (db_path, writer) = setup_wal_db(temp.path(), "wal_zero.db");
    let wal_path = temp.path().join("wal_zero.db-wal");
    let shm_path = temp.path().join("wal_zero.db-shm");
    assert!(wal_path.is_file());
    assert!(shm_path.is_file());

    let db_before = stamp(&db_path);
    let wal_before = stamp(&wal_path);
    let shm_before = stamp(&shm_path);

    let sidecar = temp.path().join("sidecar");
    let service = CoreService::new(Some(sidecar.clone())).expect("create service");
    let info = service
        .open(&db_path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
        .expect("open zero copy");
    assert_eq!(info.format, "sqlite");
    assert_eq!(info.view_mode, ViewMode::MainOnly);
    assert!(info.working_copy_dir.is_none());

    let query_id = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: DatasetId::new("events"),
            filter: None,
            sort: Vec::new(),
            page_size: Some(100),
            tz_offset_secs: None,
        })
        .expect("query zero copy");
    let page = service
        .fetch(&query_id, None, 100)
        .expect("fetch zero copy");
    assert_eq!(page.rows.len(), 10);
    assert_eq!(
        service
            .raw_read(&RawTarget::SourceMain(info.id.clone()), 0, 16)
            .expect("zero copy header"),
        b"SQLite format 3\0"
    );

    service.close(&info.id).expect("close");
    assert!(
        !sidecar.join("sources").exists(),
        "zero-copy mode must not create working copy files"
    );
    assert_unchanged(&db_path, &db_before);
    assert_unchanged(&wal_path, &wal_before);
    assert_unchanged(&shm_path, &shm_before);

    drop(writer);
}

#[test]
fn sqlite_extension_without_header_reports_unknown_or_encrypted() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("locked.db");
    fs::write(&path, b"not a sqlite database or plist header").expect("write fixture");
    let before = stamp(&path);

    let work_dir = temp.path().join("work");
    let service = CoreService::new(Some(work_dir.clone())).expect("create service");
    let info = open_working_copy(&service, &path, &work_dir);
    assert_eq!(info.format, "unknown-or-encrypted");
    let datasets = service.list_datasets(&info.id).expect("list datasets");
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0].kind, DatasetKind::RawHex);

    service.close(&info.id).expect("close");
    assert_unchanged(&path, &before);
}

#[test]
fn filter_query_on_wal_sqlite_pushdown_and_validation() {
    let temp = tempdir().expect("tempdir");
    let (db_path, writer) = setup_wal_db(temp.path(), "wal_filter.db");
    let wal_path = temp.path().join("wal_filter.db-wal");
    let shm_path = temp.path().join("wal_filter.db-shm");
    let db_before = stamp(&db_path);
    let wal_before = stamp(&wal_path);
    let shm_before = stamp(&shm_path);

    let work_dir = temp.path().join("work");
    let service = CoreService::new(Some(work_dir.clone())).expect("create service");
    let info = open_working_copy(&service, &db_path, &work_dir);
    let events_id = DatasetId::new("events");

    let validation = service
        .validate_filter("id >= 11", &info.id, &events_id)
        .expect("validate filter");
    assert!(validation.valid);
    assert!(validation.pushdown_supported);
    assert!(validation.diagnostics.is_empty());

    let invalid_expr = "id = 11";
    let invalid = service
        .validate_filter(invalid_expr, &info.id, &events_id)
        .expect("validate invalid filter");
    assert!(!invalid.valid);
    assert!(!invalid.pushdown_supported);
    assert!(!invalid.diagnostics.is_empty());
    let diagnostic = &invalid.diagnostics[0];
    assert!(diagnostic.span_start <= diagnostic.span_end);
    assert!(diagnostic.span_end <= invalid_expr.len());
    assert!(diagnostic.span_start < invalid_expr.len());

    let query_wal = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: events_id.clone(),
            filter: Some("id >= 11".to_string()),
            sort: Vec::new(),
            page_size: Some(20),
            tz_offset_secs: Some(28_800),
        })
        .expect("query filtered main+wal");
    let count_wal = service.count(&query_wal).expect("count filtered main+wal");
    assert_eq!(count_wal.exact, Some(5));
    let page_wal = service
        .fetch(&query_wal, None, 20)
        .expect("fetch filtered main+wal");
    assert_eq!(page_wal.rows.len(), 5);
    assert!(!page_wal.has_more);
    assert_eq!(page_wal.type_mismatch_count, 0);
    let ids: Vec<i64> = page_wal
        .rows
        .iter()
        .map(|row| match row.values.first() {
            Some(CellValue::Int(value)) => *value,
            other => panic!("expected integer id, got {other:?}"),
        })
        .collect();
    assert_eq!(ids, vec![11, 12, 13, 14, 15]);

    let session = service.session_log(Some(&info.id)).expect("session log");
    assert!(session
        .iter()
        .any(|event| event.kind == "filter"
            && event.meta.get("expr").map(String::as_str) == Some("id >= 11")));

    let invalid_query = service.query(QueryRequest {
        source_id: info.id.clone(),
        dataset_id: events_id.clone(),
        filter: Some(invalid_expr.to_string()),
        sort: Vec::new(),
        page_size: Some(20),
        tz_offset_secs: None,
    });
    assert!(matches!(
        invalid_query,
        Err(forensic_db_service::ServiceError::InvalidArgument(_))
    ));

    service
        .set_view_mode(&info.id, ViewMode::MainOnly)
        .expect("switch view mode");
    let query_main = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: events_id,
            filter: Some("id >= 11".to_string()),
            sort: Vec::new(),
            page_size: Some(20),
            tz_offset_secs: None,
        })
        .expect("query filtered main-only");
    let count_main = service.count(&query_main).expect("count filtered main-only");
    assert_eq!(count_main.exact, Some(0));
    let page_main = service
        .fetch(&query_main, None, 20)
        .expect("fetch filtered main-only");
    assert!(page_main.rows.is_empty());

    service.close(&info.id).expect("close");
    assert_unchanged(&db_path, &db_before);
    assert_unchanged(&wal_path, &wal_before);
    assert_unchanged(&shm_path, &shm_before);
    drop(writer);
}

#[test]
fn filter_query_on_plist_streams_and_counts_type_mismatches() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("filter_info.plist");
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "name".to_string(),
        plist::Value::String("hello".to_string()),
    );
    dict.insert("count".to_string(), plist::Value::Integer(42.into()));
    plist::Value::Dictionary(dict)
        .to_file_binary(&path)
        .expect("write binary plist");
    let before = stamp(&path);

    let work_dir = temp.path().join("work");
    let service = CoreService::new(Some(work_dir.clone())).expect("create service");
    let info = open_working_copy(&service, &path, &work_dir);
    let dataset_id = DatasetId::new("root");

    let validation = service
        .validate_filter("value == \"hello\"", &info.id, &dataset_id)
        .expect("validate plist filter");
    assert!(validation.valid);
    assert!(!validation.pushdown_supported);
    assert!(validation.diagnostics.is_empty());

    let unknown = service
        .validate_filter("missing == 1", &info.id, &dataset_id)
        .expect("validate unknown field");
    assert!(!unknown.valid);
    assert!(!unknown.diagnostics.is_empty());

    let query_id = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: dataset_id.clone(),
            filter: Some("value == \"hello\"".to_string()),
            sort: Vec::new(),
            page_size: Some(10),
            tz_offset_secs: None,
        })
        .expect("query plist filter");
    let count = service.count(&query_id).expect("count plist filter");
    assert_eq!(count.exact, Some(1));
    let page = service
        .fetch(&query_id, None, 10)
        .expect("fetch plist filter");
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.total_estimate, Some(1));
    assert!(!page.has_more);
    assert_eq!(page.type_mismatch_count, 0);
    assert!(matches!(
        page.rows[0].values.first(),
        Some(CellValue::Text(text)) if text == "/name"
    ));

    let mismatch_query = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id,
            filter: Some("value == 42".to_string()),
            sort: Vec::new(),
            page_size: Some(10),
            tz_offset_secs: None,
        })
        .expect("query plist mismatch filter");
    let mismatch_page = service
        .fetch(&mismatch_query, None, 10)
        .expect("fetch plist mismatch filter");
    assert!(mismatch_page.rows.is_empty());
    assert_eq!(mismatch_page.type_mismatch_count, 3);

    service.close(&info.id).expect("close");
    assert_unchanged(&path, &before);
}
