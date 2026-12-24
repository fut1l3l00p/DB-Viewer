use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use futileviewer_core::CoreService;
use futileviewer_service::{
    BlobExportMode, CellValue, DatasetId, DatasetKind, ExportFormat, ExportOptions, HashState,
    OpenMode, QueryRequest, RawTarget, Service, SortDir, SortSpec, ViewMode,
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
) -> futileviewer_service::SourceInfo {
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
    assert!(session.iter().any(|event| event.kind == "filter"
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
        Err(futileviewer_service::ServiceError::InvalidArgument(_))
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
    let count_main = service
        .count(&query_main)
        .expect("count filtered main-only");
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

mod m3_wiring_tests {
    use std::fs;
    use std::path::Path;
    use std::time::SystemTime;

    use futileviewer_core::CoreService;
    use futileviewer_service::{
        BlobExportMode, ByteSearchMode, DatasetId, ExportFormat, ExportOptions, OpenMode,
        QueryRequest, RawTarget, Service, SortDir, SortSpec,
    };
    use rusqlite::Connection;
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;

    fn work_copy_mode(dir: &Path) -> OpenMode {
        OpenMode::WorkingCopy {
            copy_dir: Some(dir.to_string_lossy().into_owned()),
        }
    }

    fn sha256_file(path: &Path) -> String {
        let bytes = fs::read(path).unwrap();
        let digest = Sha256::digest(&bytes);
        let mut out = String::new();
        for byte in digest {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    fn mtime(path: &Path) -> SystemTime {
        fs::metadata(path).unwrap().modified().unwrap()
    }

    #[test]
    fn byte_search_finds_wal_db_header_and_encoded_payloads_without_touching_original() {
        let dir = tempdir().unwrap();
        let evidence = dir.path().join("wal_evidence.db");
        let conn = Connection::open(&evidence).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE events (
                id INTEGER PRIMARY KEY,
                note TEXT,
                payload BLOB
             );
             INSERT INTO events (id, note, payload)
                VALUES (1, 'synthetic_utf8_payload', X'0001FF41');",
        )
        .unwrap();
        let utf16: Vec<u8> = "synthetic_utf16le_payload"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        conn.execute(
            "INSERT INTO events (id, note, payload) VALUES (?1, ?2, ?3)",
            rusqlite::params![2, "second", utf16],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        conn.execute(
            "INSERT INTO events (id, note, payload) VALUES (?1, ?2, ?3)",
            rusqlite::params![3, "wal_only_row", Vec::<u8>::new()],
        )
        .unwrap();
        let wal_path = evidence.with_file_name("wal_evidence.db-wal");
        assert!(wal_path.exists(), "fixture must have a -wal companion");

        let before_hash = sha256_file(&evidence);
        let before_mtime = mtime(&evidence);
        let wal_before_hash = sha256_file(&wal_path);

        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let service = CoreService::new(Some(work.clone())).unwrap();
        let info = service
            .open(&evidence.to_string_lossy(), work_copy_mode(&work))
            .unwrap();

        let search_id = service
            .byte_search(
                &RawTarget::SourceMain(info.id.clone()),
                ByteSearchMode::HexPattern {
                    pattern: "53 51 ?? 69 74 65".to_string(),
                },
            )
            .unwrap();
        let page = service.search_hits(&search_id, 0, 50).unwrap();
        assert!(
            page.rows.iter().any(|hit| hit.offset == 0),
            "expected hex wildcard hit at offset 0, got {:?}",
            page.rows
        );

        let search_id = service
            .byte_search(
                &RawTarget::SourceMain(info.id.clone()),
                ByteSearchMode::Text {
                    pattern: "synthetic_utf8_payload".to_string(),
                    encodings: vec!["utf-8".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .unwrap();
        let page = service.search_hits(&search_id, 0, 50).unwrap();
        assert!(
            page.rows.iter().any(|hit| hit.offset > 0 && hit.len > 0),
            "expected UTF-8 synthetic payload hit, got {:?}",
            page.rows
        );

        let search_id = service
            .byte_search(
                &RawTarget::SourceMain(info.id.clone()),
                ByteSearchMode::Text {
                    pattern: "synthetic_utf16le_payload".to_string(),
                    encodings: vec!["utf-16le".to_string()],
                    ascii_case_insensitive: false,
                },
            )
            .unwrap();
        let page = service.search_hits(&search_id, 0, 50).unwrap();
        assert!(
            page.rows.iter().any(|hit| hit.offset > 0 && hit.len > 0),
            "expected UTF-16LE synthetic payload hit, got {:?}",
            page.rows
        );

        service.close(&info.id).unwrap();
        assert_eq!(sha256_file(&evidence), before_hash);
        assert_eq!(mtime(&evidence), before_mtime);
        assert_eq!(sha256_file(&wal_path), wal_before_hash);
        drop(conn);
    }

    #[test]
    fn export_filtered_query_writes_csv_and_jsonl_with_provenance_and_log() {
        let dir = tempdir().unwrap();
        let evidence = dir.path().join("export_evidence.db");
        {
            let conn = Connection::open(&evidence).unwrap();
            conn.execute_batch(
                "CREATE TABLE events (
                    id INTEGER PRIMARY KEY,
                    label TEXT,
                    payload BLOB
                );",
            )
            .unwrap();
            for id in 10..=15 {
                conn.execute(
                    "INSERT INTO events (id, label, payload) VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, format!("row-{id}"), vec![id as u8, 0xFF]],
                )
                .unwrap();
            }
        }
        let before_hash = sha256_file(&evidence);
        let before_mtime = mtime(&evidence);

        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let service = CoreService::new(Some(work.clone())).unwrap();
        let info = service
            .open(&evidence.to_string_lossy(), work_copy_mode(&work))
            .unwrap();
        service.wait_hash(&info.id).unwrap();

        let query_id = service
            .query(QueryRequest {
                source_id: info.id.clone(),
                dataset_id: DatasetId::new("events"),
                filter: Some("id >= 11".to_string()),
                sort: vec![SortSpec {
                    field: "id".to_string(),
                    dir: SortDir::Asc,
                }],
                page_size: Some(20),
                tz_offset_secs: Some(28_800),
            })
            .unwrap();

        let csv_path = dir.path().join("out.csv");
        let csv_options = ExportOptions {
            output_path: Some(csv_path.to_string_lossy().into_owned()),
            include_metadata_header: false,
            include_decoded_timestamps: false,
            timezone: "UTC+8".to_string(),
            blob_mode: BlobExportMode::Hex,
            limit: None,
        };
        let csv_result = service
            .export(&query_id, ExportFormat::Csv, csv_options)
            .unwrap();
        assert_eq!(csv_result.format, ExportFormat::Csv);
        assert_eq!(csv_result.row_count, 5);
        let raw = fs::read(&csv_path).unwrap();
        assert!(raw.starts_with(&[0xEF, 0xBB, 0xBF]));
        let text = String::from_utf8(raw[3..].to_vec()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[0], "id,label,payload");
        let ids: Vec<i64> = lines[1..]
            .iter()
            .map(|line| line.split(',').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(ids, vec![11, 12, 13, 14, 15]);
        let meta_path = csv_result.meta_path.clone().unwrap();
        let meta: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(meta["original_path"].as_str(), Some(info.path.as_str()));
        assert_eq!(meta["dataset"].as_str(), Some("events"));
        assert_eq!(meta["filter"].as_str(), Some("id >= 11"));
        assert_eq!(meta["tz_offset_secs"].as_i64(), Some(28_800));
        assert_eq!(meta["row_count"].as_u64(), Some(5));
        assert!(meta["sha256"].as_str().is_some());
        assert!(!meta["exported_at_utc"].as_str().unwrap().is_empty());
        assert!(!meta["tool_version"].as_str().unwrap().is_empty());

        let jsonl_path = dir.path().join("out.jsonl");
        let jsonl_options = ExportOptions {
            output_path: Some(jsonl_path.to_string_lossy().into_owned()),
            include_metadata_header: false,
            include_decoded_timestamps: false,
            timezone: "UTC+8".to_string(),
            blob_mode: BlobExportMode::Base64,
            limit: None,
        };
        let jsonl_result = service
            .export(&query_id, ExportFormat::JsonLines, jsonl_options)
            .unwrap();
        assert_eq!(jsonl_result.format, ExportFormat::JsonLines);
        assert_eq!(jsonl_result.row_count, 5);
        assert!(jsonl_result.meta_path.is_none());
        let jsonl_text = fs::read_to_string(&jsonl_path).unwrap();
        let json_lines: Vec<&str> = jsonl_text.lines().collect();
        assert_eq!(json_lines.len(), 6);
        let first: serde_json::Value = serde_json::from_str(json_lines[0]).unwrap();
        assert_eq!(first["_meta"]["dataset"].as_str(), Some("events"));
        assert_eq!(first["_meta"]["filter"].as_str(), Some("id >= 11"));
        assert_eq!(first["_meta"]["row_count"].as_u64(), Some(5));
        let mut json_ids = Vec::new();
        for line in &json_lines[1..] {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            json_ids.push(row["id"].as_i64().unwrap());
            assert!(row["payload"].is_string());
        }
        assert_eq!(json_ids, vec![11, 12, 13, 14, 15]);

        let events = service.session_log(Some(&info.id)).unwrap();
        let log_json = serde_json::to_string(&events).unwrap();
        assert!(
            log_json.matches("\"export\"").count() >= 2,
            "expected export session log events in {log_json}"
        );

        service.close(&info.id).unwrap();
        assert_eq!(sha256_file(&evidence), before_hash);
        assert_eq!(mtime(&evidence), before_mtime);
    }
}

#[test]
fn n02_zero_copy_wal_only_table_recovery_resolves_table_and_real_columns() {
    let work = tempdir().expect("workdir");
    let sidecar = tempdir().expect("sidecar");
    let db_path = work.path().join("n02_wal_only.sqlite");
    let _writer = Connection::open(&db_path).expect("open writer");
    _writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             PRAGMA secure_delete = OFF;
             CREATE TABLE base (id INTEGER PRIMARY KEY, body TEXT);
             INSERT INTO base (id, body) VALUES (1, 'BASE_SEED');
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .expect("seed base db");
    // Create and mutate a table entirely in the WAL so it is absent from the main DB.
    _writer
        .execute_batch(
            "CREATE TABLE wal_new (id INTEGER PRIMARY KEY, tombstone TEXT);
             INSERT INTO wal_new (id, tombstone) VALUES (1, 'ZERO_COPY_OLD_WAL_NEW_MARKER');
             UPDATE wal_new SET tombstone = 'ZERO_COPY_LIVE_VALUE' WHERE id = 1;",
        )
        .expect("seed wal-only table");
    let wal_path = work.path().join("n02_wal_only.sqlite-wal");
    assert!(
        wal_path.is_file() && fs::metadata(&wal_path).expect("wal meta").len() > 0,
        "expected non-empty uncheckpointed -wal companion"
    );

    let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
    let info = service
        .open(&db_path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
        .expect("open zero-copy immutable");

    let report = service
        .recover_deleted_report_filtered(&info.id, 64, 10, Some("zero_copy_old_wal_new_marker"))
        .expect("recover filtered report");
    let record = report
        .records
        .iter()
        .find(|record| {
            record.table_name.as_deref() == Some("wal_new")
                && record
                    .fields
                    .iter()
                    .any(|field| field.value == "ZERO_COPY_OLD_WAL_NEW_MARKER")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected WAL-only table record with table_name=wal_new, got {:?}",
                report.records
            )
        });
    let field_names: Vec<&str> = record.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        field_names,
        vec!["id", "tombstone"],
        "WAL-only table must resolve real column names"
    );
    assert!(
        !field_names
            .iter()
            .any(|name| name.is_empty() || name.starts_with("col_")),
        "columns must not fall back to null/col_N: {field_names:?}"
    );
    let id_value = record
        .fields
        .iter()
        .find(|field| field.name == "id")
        .map(|field| field.value.as_str());
    assert_eq!(
        id_value,
        Some("1"),
        "overlay-discovered INTEGER PRIMARY KEY column must be merged for recovery"
    );

    service
        .close_with_report(&info.id)
        .expect("close zero-copy source");
    drop(_writer);
}

#[test]
fn n05_targeted_recovery_finds_exact_row_amid_noise_frames() {
    let work = tempdir().expect("workdir");
    let sidecar = tempdir().expect("sidecar");
    let db_path = work.path().join("n05_targeted.sqlite");
    let _writer = Connection::open(&db_path).expect("open writer");
    _writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             PRAGMA secure_delete = OFF;
             CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZNAME TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO ZASSET (Z_PK, ZNAME) VALUES (1, 'UNRELATED_NOISE_1');
             UPDATE ZASSET SET ZNAME = 'UNRELATED_NOISE_2' WHERE Z_PK = 1;
             INSERT INTO ZASSET (Z_PK, ZNAME) VALUES (42, 'ALICE_PHONE_NUMBER');
             UPDATE ZASSET SET ZNAME = 'ALICE_CURRENT_NUMBER' WHERE Z_PK = 42;
             UPDATE ZASSET SET ZNAME = 'UNRELATED_NOISE_3' WHERE Z_PK = 1;",
        )
        .expect("seed targeted wal history");

    let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
    let info = service
        .open(
            &db_path.to_string_lossy(),
            OpenMode::WorkingCopy { copy_dir: None },
        )
        .expect("open source");
    let report = service
        .recover_deleted_report_targeted(&info.id, 64, 5, None, Some("ZASSET"), Some(42))
        .expect("targeted recover");
    assert!(
        report.records.iter().all(|record| record.rowid == 42
            && record
                .table_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("ZASSET"))),
        "targeted recovery must only return table=ZASSET rowid=42 records: {:?}",
        report.records
    );
    let target = report
        .records
        .iter()
        .find(|record| {
            record
                .fields
                .iter()
                .any(|field| field.name == "ZNAME" && field.value == "ALICE_PHONE_NUMBER")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected exact row 42 with ALICE_PHONE_NUMBER, got {:?}",
                report.records
            )
        });
    assert_eq!(target.rowid, 42);
    assert_eq!(target.table_name.as_deref(), Some("ZASSET"));
    assert_eq!(
        target
            .fields
            .iter()
            .find(|field| field.name == "Z_PK")
            .map(|field| field.value.as_str()),
        Some("42")
    );

    service.close_with_report(&info.id).expect("close source");
    drop(_writer);
}

#[test]
fn n04_large_text_stream_reports_real_row_count_and_pages_final_line() {
    let work = tempdir().expect("workdir");
    let sidecar = tempdir().expect("sidecar");
    let path = work.path().join("n04_large.log");
    let line_count: u64 = 140_000;
    let width = 250usize;
    {
        let file = File::create(&path).expect("create large log");
        let mut writer = std::io::BufWriter::new(file);
        let pad = [b'x'; 250];
        for idx in 0..line_count {
            let prefix = format!("LINE_{idx:07}_");
            writer.write_all(prefix.as_bytes()).expect("write prefix");
            writer
                .write_all(&pad[..width - prefix.len()])
                .expect("write pad");
            writer.write_all(b"\n").expect("write newline");
        }
        writer.flush().expect("flush log");
    }
    let file_size = fs::metadata(&path).expect("stat log").len();
    assert!(
        file_size > 32 * 1024 * 1024,
        "fixture must exceed legacy 32 MiB text cap, got {file_size} bytes"
    );

    let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
    let info = service
        .open(&path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
        .expect("open large text source");
    let datasets = service.list_datasets(&info.id).expect("list datasets");
    assert_eq!(datasets.len(), 1);
    assert_eq!(
        datasets[0].row_count_estimate,
        Some(line_count),
        "datasets() must report the real line count instead of the legacy 112598-ish cap"
    );

    let query_id = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: datasets[0].id.clone(),
            filter: None,
            sort: Vec::new(),
            page_size: Some(10),
            tz_offset_secs: None,
        })
        .expect("query large text");
    let final_page = service
        .fetch(&query_id, Some((line_count - 3).to_string()), 10)
        .expect("fetch final page");
    assert_eq!(final_page.rows.len(), 3);
    assert!(!final_page.has_more);
    assert_eq!(
        final_page.total_estimate,
        Some(line_count),
        "complete index should expose exact total estimate"
    );
    assert_eq!(
        final_page.rows.last().and_then(|row| row.rowid),
        Some(line_count as i64)
    );
    assert_eq!(
        final_page.rows.last().and_then(|row| row.values.first()),
        Some(&CellValue::Int(line_count as i64))
    );
    match final_page.rows.last().and_then(|row| row.values.get(1)) {
        Some(CellValue::Text(text)) => {
            assert!(
                text.starts_with("LINE_0139999_"),
                "unexpected last line: {text}"
            );
            assert_eq!(text.len(), width);
        }
        other => panic!("unexpected last line cell: {other:?}"),
    }

    // Fast descending pagination should also start from the true last line.
    let desc_query = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: datasets[0].id.clone(),
            filter: None,
            sort: vec![SortSpec {
                field: "line_no".to_string(),
                dir: SortDir::Desc,
            }],
            page_size: Some(2),
            tz_offset_secs: None,
        })
        .expect("descending text query");
    let desc_page = service
        .fetch(&desc_query, None, 2)
        .expect("fetch descending page");
    assert_eq!(desc_page.rows.len(), 2);
    assert!(desc_page.has_more);
    assert_eq!(desc_page.rows[0].rowid, Some(line_count as i64));
    assert_eq!(desc_page.rows[1].rowid, Some((line_count - 1) as i64));

    // Streaming filter over the >32 MiB file must not drop tail lines.
    let filter_query = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: datasets[0].id.clone(),
            filter: Some("line_no >= 139998".to_string()),
            sort: Vec::new(),
            page_size: Some(2),
            tz_offset_secs: None,
        })
        .expect("filtered text query");
    let filtered_count = service.count(&filter_query).expect("count filtered text");
    assert_eq!(filtered_count.exact, Some(3));
    let filtered_first = service
        .fetch(&filter_query, None, 2)
        .expect("fetch filtered page 1");
    assert_eq!(filtered_first.rows.len(), 2);
    assert!(filtered_first.has_more);
    let filtered_second = service
        .fetch(&filter_query, filtered_first.next_cursor.clone(), 2)
        .expect("fetch filtered page 2");
    assert_eq!(filtered_second.rows.len(), 1);
    assert!(!filtered_second.has_more);
    assert_eq!(filtered_second.rows[0].rowid, Some(line_count as i64));

    // Export must page through the TextStream backend without the legacy text caps.
    service.wait_hash(&info.id).expect("wait evidence hash");
    let export_path = work.path().join("n04_export.jsonl");
    let export_result = service
        .export(
            &query_id,
            ExportFormat::JsonLines,
            ExportOptions {
                output_path: Some(export_path.to_string_lossy().into_owned()),
                include_metadata_header: false,
                include_decoded_timestamps: false,
                timezone: "UTC+8".to_string(),
                blob_mode: BlobExportMode::Skip,
                limit: Some(3),
            },
        )
        .expect("export text stream page");
    assert_eq!(export_result.row_count, 3);
    let exported = fs::read_to_string(&export_path).expect("read text export");
    // JSON Lines always writes the `_meta` provenance object as its first line.
    assert_eq!(exported.lines().count(), 4);
    assert!(exported.contains("LINE_0000000_"));

    service
        .close_with_report(&info.id)
        .expect("close large text source");
    assert_eq!(
        fs::metadata(&path).expect("stat log after close").len(),
        file_size,
        "original text evidence must remain unchanged"
    );
}

#[test]
fn n15_text_stream_content_sort_pagination_and_single_pass_export() {
    let work = tempdir().expect("workdir");
    let sidecar = tempdir().expect("sidecar");
    let path = work.path().join("n15_sort_export.log");
    {
        let file = File::create(&path).expect("create sort log");
        let mut writer = std::io::BufWriter::new(file);
        for idx in 0..1500usize {
            let value = (idx * 37) % 1500;
            writeln!(writer, "N15_VALUE_{value:04}").expect("write log line");
        }
        writer.flush().expect("flush log");
    }
    let file_size_before = fs::metadata(&path).expect("stat log").len();
    let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
    let info = service
        .open(&path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
        .expect("open sort log");
    let datasets = service.list_datasets(&info.id).expect("list datasets");
    assert_eq!(datasets.len(), 1);
    let dataset_id = datasets[0].id.clone();

    // Repeated pagination over a content-sorted TextStream must stay correct
    // and reuse the materialized cache without rescanning/resorting per page.
    let sorted_query = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: dataset_id.clone(),
            filter: None,
            sort: vec![SortSpec {
                field: "content".to_string(),
                dir: SortDir::Asc,
            }],
            page_size: Some(137),
            tz_offset_secs: None,
        })
        .expect("content sort query");
    let mut cursor: Option<String> = None;
    let mut sorted_values: Vec<String> = Vec::new();
    let first_page = service
        .fetch(&sorted_query, None, 137)
        .expect("fetch first sorted page");
    let first_page_repeat = service
        .fetch(&sorted_query, None, 137)
        .expect("refetch first sorted page from cache");
    assert_eq!(
        first_page.rows, first_page_repeat.rows,
        "cached page must be deterministic"
    );
    let mut page_count = 0usize;
    loop {
        let page = if cursor.is_none() && page_count == 0 {
            first_page.clone()
        } else {
            service
                .fetch(&sorted_query, cursor.clone(), 137)
                .expect("fetch next sorted page")
        };
        page_count += 1;
        assert!(page_count <= 20, "sorted pagination did not terminate");
        for row in &page.rows {
            match row.values.get(1) {
                Some(CellValue::Text(text)) => sorted_values.push(text.clone()),
                other => panic!("expected text content, got {other:?}"),
            }
        }
        if page.has_more {
            cursor = page.next_cursor.clone();
        } else {
            break;
        }
    }
    let mut expected_values: Vec<String> = (0..1500)
        .map(|value| format!("N15_VALUE_{value:04}"))
        .collect();
    expected_values.sort();
    assert_eq!(sorted_values, expected_values);
    assert_eq!(page_count, 11);

    // Single-pass filtered export (JSON Lines and CSV) must include every
    // matching row without O(pages x N) pagination rescans.
    service.wait_hash(&info.id).expect("wait evidence hash");
    let filtered_query = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: dataset_id.clone(),
            filter: Some("line_no > 1400".to_string()),
            sort: Vec::new(),
            page_size: None,
            tz_offset_secs: None,
        })
        .expect("filtered text query");
    let jsonl_path = work.path().join("n15_export.jsonl");
    let jsonl_result = service
        .export(
            &filtered_query,
            ExportFormat::JsonLines,
            ExportOptions {
                output_path: Some(jsonl_path.to_string_lossy().into_owned()),
                include_metadata_header: false,
                include_decoded_timestamps: false,
                timezone: "UTC+8".to_string(),
                blob_mode: BlobExportMode::Skip,
                limit: None,
            },
        )
        .expect("export filtered jsonl");
    assert_eq!(jsonl_result.row_count, 100);
    let jsonl_text = fs::read_to_string(&jsonl_path).expect("read jsonl export");
    let jsonl_lines: Vec<&str> = jsonl_text.lines().collect();
    assert_eq!(jsonl_lines.len(), 101, "meta line plus 100 data rows");
    let first_exported: serde_json::Value =
        serde_json::from_str(jsonl_lines[1]).expect("parse exported row");
    assert_eq!(first_exported["line_no"], 1401);
    assert!(first_exported["content"]
        .as_str()
        .is_some_and(|value| value.starts_with("N15_VALUE_")));
    let last_exported: serde_json::Value =
        serde_json::from_str(jsonl_lines[100]).expect("parse last exported row");
    assert_eq!(last_exported["line_no"], 1500);

    let csv_path = work.path().join("n15_export.csv");
    let csv_result = service
        .export(
            &filtered_query,
            ExportFormat::Csv,
            ExportOptions {
                output_path: Some(csv_path.to_string_lossy().into_owned()),
                include_metadata_header: false,
                include_decoded_timestamps: false,
                timezone: "UTC+8".to_string(),
                blob_mode: BlobExportMode::Skip,
                limit: None,
            },
        )
        .expect("export filtered csv");
    assert_eq!(csv_result.row_count, 100);
    let csv_text = fs::read_to_string(&csv_path).expect("read csv export");
    assert_eq!(csv_text.lines().count(), 101);
    assert!(csv_text
        .lines()
        .any(|line| line.starts_with("1401,N15_VALUE_")));
    assert!(csv_text
        .lines()
        .any(|line| line.starts_with("1500,N15_VALUE_")));

    service
        .close_with_report(&info.id)
        .expect("close sort log source");
    assert_eq!(
        fs::metadata(&path).expect("stat log after close").len(),
        file_size_before
    );
}

#[test]
fn n26_over_budget_filtered_text_stream_resume_cursor_scans_forward_once() {
    let work = tempdir().expect("workdir");
    let sidecar = tempdir().expect("sidecar");
    let path = work.path().join("n26_large_filtered.log");
    let mut expected_lines: Vec<i64> = Vec::new();
    {
        let file = File::create(&path).expect("create n26 log");
        let mut writer = std::io::BufWriter::new(file);
        for idx in 0..500_050usize {
            if idx % 700 == 10 {
                expected_lines.push((idx + 1) as i64);
                writeln!(writer, "MATCH_{idx:06}").expect("write match line");
            } else {
                writeln!(writer, "plain_{idx:06}").expect("write plain line");
            }
        }
        writer.flush().expect("flush n26 log");
    }
    assert!(expected_lines.len() > 100);
    let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
    let info = service
        .open(&path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
        .expect("open n26 log");
    let datasets = service.list_datasets(&info.id).expect("list datasets");
    let dataset_id = datasets[0].id.clone();
    let query = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id,
            filter: Some("content contains \"MATCH_\"".to_string()),
            sort: Vec::new(),
            page_size: Some(50),
            tz_offset_secs: None,
        })
        .expect("filtered over-budget query");

    let first = service.fetch(&query, None, 50).expect("fetch first page");
    assert_eq!(first.rows.len(), 50);
    assert!(first.has_more);
    let resume_cursor = first
        .next_cursor
        .clone()
        .expect("first page must expose a resume cursor");
    assert!(
        resume_cursor.starts_with("line:"),
        "over-budget filtered line_no:asc cursor must encode resume line, got {resume_cursor}"
    );

    let second = service
        .fetch(&query, Some(resume_cursor.clone()), 50)
        .expect("fetch second page with resume cursor");
    let second_legacy = service
        .fetch(&query, Some("50".to_string()), 50)
        .expect("fetch second page with legacy integer cursor");
    assert_eq!(
        second.rows, second_legacy.rows,
        "resume cursor output must match legacy integer cursor offset output"
    );
    assert!(second.next_cursor.is_some());

    let mut actual_lines: Vec<i64> = Vec::new();
    let mut collect = |rows: &[futileviewer_service::RowData]| {
        for row in rows {
            match row.values.first() {
                Some(CellValue::Int(line_no)) => actual_lines.push(*line_no),
                other => panic!("expected line_no integer cell, got {other:?}"),
            }
            assert_eq!(
                row.values.first().and_then(|value| match value {
                    CellValue::Int(line_no) => Some(*line_no),
                    _ => None,
                }),
                row.rowid
            );
        }
    };
    collect(&first.rows);
    collect(&second.rows);
    let mut cursor = second.next_cursor.clone();
    while let Some(next_cursor) = cursor {
        let page = service
            .fetch(&query, Some(next_cursor), 50)
            .expect("fetch resumed page");
        assert!(!page.rows.is_empty());
        collect(&page.rows);
        let next_cursor = page.next_cursor.clone();
        assert!(
            next_cursor
                .as_deref()
                .is_none_or(|value| value.starts_with("line:")),
            "all subsequent over-budget filtered cursors must use resume-line format"
        );
        cursor = if page.has_more { next_cursor } else { None };
    }
    assert_eq!(actual_lines, expected_lines);
    service.close(&info.id).expect("close n26 source");
}

#[test]
fn n07_close_fast_on_exit_removes_working_copy_and_skips_rehash() {
    let work = tempdir().expect("workdir");
    let sidecar = tempdir().expect("sidecar");
    let db_path = work.path().join("n07_exit.sqlite");
    {
        let conn = Connection::open(&db_path).expect("create db");
        conn.execute_batch(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
             INSERT INTO t VALUES (1, 'fast-exit');",
        )
        .expect("seed db");
    }
    let original_bytes = fs::read(&db_path).expect("read original db");

    let service = CoreService::new(Some(sidecar.path().to_path_buf())).expect("service");
    let info = service
        .open(
            &db_path.to_string_lossy(),
            OpenMode::WorkingCopy { copy_dir: None },
        )
        .expect("open working copy");
    let copy_dir = PathBuf::from(info.working_copy_dir.clone().expect("working copy dir"));
    assert!(copy_dir.exists(), "working copy must exist while open");

    service
        .close_fast_on_exit(&info.id)
        .expect("fast close on exit must succeed");
    assert!(
        !copy_dir.exists(),
        "fast exit close must remove the working copy directory"
    );
    assert!(
        service.list_sources().expect("list sources").is_empty(),
        "fast exit close must detach the source"
    );
    let events = service.session_log(Some(&info.id)).expect("session log");
    assert!(
        events
            .iter()
            .any(|event| event.kind == "close_fast_skip_rehash"),
        "fast exit close must log that rehash was skipped: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event.kind == "close" && event.meta.get("fast").map(String::as_str) == Some("true")
        }),
        "working copy cleanup must be logged as fast close: {events:?}"
    );
    assert!(
        !events.iter().any(|event| {
            event.kind == "verify" && event.meta.get("rehash").map(String::as_str) == Some("true")
        }),
        "fast exit close must not synchronously rehash the original: {events:?}"
    );
    assert_eq!(
        fs::read(&db_path).expect("re-read original db"),
        original_bytes,
        "original evidence bytes must remain unchanged"
    );
}

#[test]
fn n27_over_budget_text_stream_filter_desc_uses_reverse_resume_cursor() {
    use std::io::Write;

    let dir = tempdir().expect("tempdir");
    let log_path = dir.path().join("desc_resume.log");
    let mut file = fs::File::create(&log_path).expect("create log");
    // Write 500_002 lines (> 500_000 row materialization budget) so filtered queries take streaming path.
    for i in 1..=500_002u64 {
        writeln!(file, "L{i:06} ok").expect("write line");
    }
    file.flush().expect("flush");
    drop(file);

    let service = CoreService::new(None).expect("service");
    let info = service
        .open(&log_path.to_string_lossy(), OpenMode::ZeroCopyImmutable)
        .expect("open log");
    let ds = DatasetId::new("text:lines");
    let qid = service
        .query(QueryRequest {
            source_id: info.id.clone(),
            dataset_id: ds,
            filter: Some("line_no >= 499995".to_string()),
            sort: vec![SortSpec {
                field: "line_no".to_string(),
                dir: SortDir::Desc,
            }],
            page_size: Some(2),
            tz_offset_secs: None,
        })
        .expect("query desc");

    let p1 = service.fetch(&qid, None, 2).expect("page 1");
    let line_nos = |page: &futileviewer_service::PageResult<futileviewer_service::RowData>| {
        page.rows
            .iter()
            .map(|r| match r.values.first() {
                Some(CellValue::Int(v)) => *v,
                other => panic!("expected Int line_no, got {other:?}"),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(line_nos(&p1), vec![500_002, 500_001]);
    assert!(p1.has_more);
    assert_eq!(p1.total_estimate, None);
    let c1 = p1.next_cursor.clone().expect("next cursor");
    assert!(
        c1.starts_with("rline:"),
        "expected reverse resume cursor, got {c1}"
    );

    let p2 = service.fetch(&qid, Some(c1), 2).expect("page 2");
    assert_eq!(line_nos(&p2), vec![500_000, 499_999]);
    assert!(p2.has_more);

    // Legacy plain integer offset remains backward-compatible.
    let p2_legacy = service
        .fetch(&qid, Some("2".to_string()), 2)
        .expect("page 2 legacy");
    assert_eq!(line_nos(&p2_legacy), vec![500_000, 499_999]);

    // Invalid cursors return InvalidArgument.
    assert!(service.fetch(&qid, Some("rline:1".to_string()), 2).is_err());
    assert!(service
        .fetch(&qid, Some("line:1:0".to_string()), 2)
        .is_err());
    assert!(service
        .fetch(&qid, Some("rline:1:2:3".to_string()), 2)
        .is_err());

    service.close(&info.id).expect("close");
}
