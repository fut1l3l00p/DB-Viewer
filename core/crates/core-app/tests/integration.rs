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


mod m3_wiring_tests {
    use std::fs;
    use std::path::Path;
    use std::time::SystemTime;

    use forensic_db_core::CoreService;
    use forensic_db_service::{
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