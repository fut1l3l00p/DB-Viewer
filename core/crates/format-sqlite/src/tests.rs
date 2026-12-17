use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use forensic_db_service::{
    BlobRefId, CellValue, DatasetId, DatasetKind, DatasetSummary, ServiceError, SortDir, SortSpec,
    SourceId, ViewMode,
};
use rusqlite::Connection;
use tempfile::{tempdir, TempDir};

use crate::{build_immutable_uri, is_sqlite_header, open_hardened, SqliteSource};

fn build_db(setup: impl FnOnce(&Connection)) -> (TempDir, PathBuf) {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("test.db");
    let connection = Connection::open(&path).expect("open writer");
    setup(&connection);
    drop(connection);
    (temp, path)
}

fn source_for(path: &Path, mode: ViewMode) -> SqliteSource {
    SqliteSource::open(SourceId::new("source-1"), path.to_path_buf(), mode).expect("open source")
}

fn dataset_kind(datasets: &[DatasetSummary], name: &str) -> DatasetKind {
    datasets
        .iter()
        .find(|dataset| dataset.name == name)
        .unwrap_or_else(|| panic!("missing dataset {name:?}"))
        .kind
        .clone()
}

fn first_int(row: &forensic_db_service::RowData) -> i64 {
    match row.values.first() {
        Some(CellValue::Int(value)) => *value,
        other => panic!("expected integer cell, got {other:?}"),
    }
}

#[test]
fn header_sniff_matches_sqlite_magic() {
    assert!(is_sqlite_header(b"SQLite format 3\0rest of header"));
    assert!(is_sqlite_header(b"SQLite format 3\0"));
    assert!(!is_sqlite_header(b"SQLite format 3"));
    assert!(!is_sqlite_header(b"not a database"));
    assert!(!is_sqlite_header(b""));
}

#[test]
fn main_with_wal_and_main_only_report_different_row_counts() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("wal.db");
    let writer = Connection::open(&path).expect("open writer");
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL; \
             PRAGMA wal_autocheckpoint = 0; \
             CREATE TABLE events (id INTEGER PRIMARY KEY, name TEXT NOT NULL);",
        )
        .expect("setup wal database");
    for index in 0..10 {
        writer
            .execute(
                "INSERT INTO events (name) VALUES (?1)",
                [format!("main-{index}")],
            )
            .expect("insert main row");
    }
    writer
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .expect("checkpoint main rows");
    for index in 0..5 {
        writer
            .execute(
                "INSERT INTO events (name) VALUES (?1)",
                [format!("wal-{index}")],
            )
            .expect("insert wal row");
    }

    let wal_path = temp.path().join("wal.db-wal");
    assert!(wal_path.is_file(), "self-generated WAL file must exist");

    let source_wal = source_for(&path, ViewMode::MainWithWal);
    let count_wal = source_wal
        .count_rows(&DatasetId::new("events"), None, None)
        .expect("count main+wal");
    assert_eq!(count_wal.exact, Some(15));
    assert!(count_wal.is_exact);

    let source_main = source_for(&path, ViewMode::MainOnly);
    let count_main = source_main
        .count_rows(&DatasetId::new("events"), None, None)
        .expect("count main only");
    assert_eq!(count_main.exact, Some(10));
    assert!(count_main.is_exact);

    drop(writer);
}

#[test]
fn hardening_blocks_writes_attach_and_extension_loading() {
    let (_temp, path) = build_db(|connection| {
        connection
            .execute_batch(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); \
                 INSERT INTO items (name) VALUES ('original');",
            )
            .expect("setup");
    });

    let connection = open_hardened(&path, ViewMode::MainWithWal).expect("open hardened");
    let query_only: i64 = connection
        .query_row("PRAGMA query_only", [], |row| row.get(0))
        .expect("query_only pragma");
    let trusted_schema: i64 = connection
        .query_row("PRAGMA trusted_schema", [], |row| row.get(0))
        .expect("trusted_schema pragma");
    assert_eq!(query_only, 1);
    assert_eq!(trusted_schema, 0);

    assert!(connection
        .execute_batch("INSERT INTO items (name) VALUES ('mutated');")
        .is_err());
    assert!(connection
        .execute_batch("UPDATE items SET name = 'mutated';")
        .is_err());
    assert!(connection
        .execute_batch("DELETE FROM items;")
        .is_err());
    assert!(connection
        .execute_batch("CREATE TABLE extra (x INTEGER);")
        .is_err());
    assert!(connection
        .execute_batch("DROP TABLE items;")
        .is_err());
    assert!(connection
        .execute_batch("ATTACH DATABASE ':memory:' AS aux;")
        .is_err());
    assert!(connection
        .query_row("SELECT load_extension('missing')", [], |row| {
            row.get::<_, Option<String>>(0)
        })
        .is_err());

    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
        .expect("read still allowed");
    assert_eq!(count, 1);

    let unsupported = open_hardened(&path, ViewMode::WalFrames);
    assert!(matches!(unsupported, Err(ServiceError::Unsupported(_))));
}

#[test]
fn keyset_pagination_walks_all_pages_with_accurate_has_more() {
    let (_temp, path) = build_db(|connection| {
        connection
            .execute_batch(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL);",
            )
            .expect("create table");
        for index in 1..=25i64 {
            connection
                .execute(
                    "INSERT INTO items (id, label) VALUES (?1, ?2)",
                    rusqlite::params![index, format!("item-{index:02}")],
                )
                .expect("insert");
        }
        connection
            .execute_batch("DELETE FROM items WHERE id IN (3, 11);")
            .expect("create rowid gaps");
    });
    let source = source_for(&path, ViewMode::MainWithWal);
    let dataset = DatasetId::new("items");

    let mut cursor: Option<String> = None;
    let mut page_sizes = Vec::new();
    let mut seen_ids = Vec::new();
    let mut page_count = 0;
    loop {
        let page = source
            .fetch_page(&dataset, cursor.as_deref(), 7, &[], None, None)
            .expect("fetch page");
        page_count += 1;
        assert!(page_count <= 10, "pagination did not terminate");
        page_sizes.push(page.rows.len());
        for row in &page.rows {
            let id = first_int(row);
            seen_ids.push(id);
            assert_eq!(row.rowid, Some(id));
        }
        if page.has_more {
            assert_eq!(page.rows.len(), 7);
            cursor = Some(page.next_cursor.expect("cursor while has_more"));
        } else {
            assert!(page.next_cursor.is_none());
            assert!(page.rows.len() <= 7);
            break;
        }
    }
    assert_eq!(page_sizes, vec![7, 7, 7, 2]);
    let expected: Vec<i64> = (1..=25i64).filter(|id| *id != 3 && *id != 11).collect();
    assert_eq!(seen_ids, expected);

    // Custom sort falls back to OFFSET pagination and still terminates.
    let sort = [SortSpec {
        field: "label".to_string(),
        dir: SortDir::Desc,
    }];
    let mut cursor: Option<String> = None;
    let mut sorted = Vec::new();
    loop {
        let page = source
            .fetch_page(&dataset, cursor.as_deref(), 5, &sort, None, None)
            .expect("fetch sorted page");
        for row in &page.rows {
            match &row.values[1] {
                CellValue::Text(label) => sorted.push(label.clone()),
                other => panic!("expected text label, got {other:?}"),
            }
        }
        if page.has_more {
            cursor = page.next_cursor;
        } else {
            assert!(page.next_cursor.is_none());
            break;
        }
    }
    let mut expected_labels: Vec<String> =
        (1..=25i64).filter(|id| *id != 3 && *id != 11).map(|id| format!("item-{id:02}")).collect();
    expected_labels.sort();
    expected_labels.reverse();
    assert_eq!(sorted, expected_labels);
}

#[test]
fn without_rowid_tables_are_detected_and_paginated_by_single_pk() {
    let (_temp, path) = build_db(|connection| {
        connection
            .execute_batch(
                "CREATE TABLE kv_single (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID; \
                 CREATE TABLE kv_composite (a INTEGER, b TEXT, v TEXT, PRIMARY KEY (a, b)) WITHOUT ROWID; \
                 CREATE TABLE normal_t (id INTEGER PRIMARY KEY, v TEXT); \
                 CREATE TABLE decoy (\"without rowid\" TEXT); \
                 CREATE VIEW kv_view AS SELECT k, v FROM kv_single;",
            )
            .expect("create tables");
        let keys = ["k10", "k02", "k12", "k01", "k07", "k05", "k11", "k03", "k09", "k04", "k08", "k06"];
        for key in keys {
            connection
                .execute(
                    "INSERT INTO kv_single (k, v) VALUES (?1, ?2)",
                    rusqlite::params![key, format!("value-{key}")],
                )
                .expect("insert kv_single");
        }
        for index in 0..7i64 {
            connection
                .execute(
                    "INSERT INTO kv_composite (a, b, v) VALUES (?1, ?2, ?3)",
                    rusqlite::params![index / 2, format!("b{}", index % 2), format!("v{index}")],
                )
                .expect("insert kv_composite");
        }
        connection
            .execute(
                "INSERT INTO normal_t (id, v) VALUES (1, 'row')",
                [],
            )
            .expect("insert normal_t");
    });
    let source = source_for(&path, ViewMode::MainWithWal);
    let datasets = source.list_datasets().expect("list datasets");

    assert_eq!(dataset_kind(&datasets, "kv_single"), DatasetKind::WithoutRowidTable);
    assert_eq!(
        dataset_kind(&datasets, "kv_composite"),
        DatasetKind::WithoutRowidTable
    );
    assert_eq!(dataset_kind(&datasets, "normal_t"), DatasetKind::Table);
    assert_eq!(dataset_kind(&datasets, "decoy"), DatasetKind::Table);
    assert_eq!(dataset_kind(&datasets, "kv_view"), DatasetKind::View);

    let single_id = DatasetId::new("kv_single");
    let schema = source.schema(&single_id).expect("kv_single schema");
    assert_eq!(schema.primary_key, vec!["k".to_string()]);
    assert!(schema.rowid_column.is_none());
    assert!(schema.fields.iter().all(|field| field.pushdown));

    let mut cursor: Option<String> = None;
    let mut keys_seen = Vec::new();
    let mut pages = 0;
    loop {
        let page = source
            .fetch_page(&single_id, cursor.as_deref(), 5, &[], None, None)
            .expect("fetch kv_single page");
        pages += 1;
        assert!(pages <= 10, "without-rowid pagination did not terminate");
        for row in &page.rows {
            assert!(row.rowid.is_none());
            match &row.values[0] {
                CellValue::Text(key) => keys_seen.push(key.clone()),
                other => panic!("expected text key, got {other:?}"),
            }
        }
        if page.has_more {
            assert_eq!(page.rows.len(), 5);
            cursor = page.next_cursor;
        } else {
            assert!(page.next_cursor.is_none());
            break;
        }
    }
    assert_eq!(pages, 3);
    let mut expected_keys: Vec<String> = (1..=12).map(|index| format!("k{index:02}")).collect();
    expected_keys.sort();
    assert_eq!(keys_seen, expected_keys);

    // Composite primary key uses OFFSET fallback and exposes both PK columns.
    let composite_id = DatasetId::new("kv_composite");
    let composite_schema = source.schema(&composite_id).expect("kv_composite schema");
    assert_eq!(
        composite_schema.primary_key,
        vec!["a".to_string(), "b".to_string()]
    );
    assert!(composite_schema.rowid_column.is_none());
    let mut cursor: Option<String> = None;
    let mut total = 0usize;
    loop {
        let page = source
            .fetch_page(&composite_id, cursor.as_deref(), 4, &[], None, None)
            .expect("fetch composite page");
        assert!(page.rows.len() <= 4);
        total += page.rows.len();
        if page.has_more {
            cursor = page.next_cursor;
        } else {
            assert!(page.next_cursor.is_none());
            break;
        }
    }
    assert_eq!(total, 7);

    let view_id = DatasetId::new("kv_view");
    let view_schema = source.schema(&view_id).expect("view schema");
    assert!(view_schema.rowid_column.is_none());
    assert!(view_schema.primary_key.is_empty());
    let view_page = source
        .fetch_page(&view_id, None, 3, &[], None, None)
        .expect("fetch view page");
    assert_eq!(view_page.rows.len(), 3);
    assert!(view_page.has_more);
}

#[test]
fn blob_columns_produce_blob_refs_and_support_sliced_reads() {
    let bytes: Vec<u8> = (0..200u16).map(|value| (value % 256) as u8).collect();
    let kv_bytes: Vec<u8> = (0..40u8).map(|value| value.wrapping_mul(3)).collect();
    let (_temp, path) = build_db(|connection| {
        connection
            .execute_batch(
                "CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB, name TEXT); \
                 CREATE TABLE blob_kv (k TEXT PRIMARY KEY, data BLOB) WITHOUT ROWID;",
            )
            .expect("create blob tables");
        connection
            .execute(
                "INSERT INTO blobs (id, data, name) VALUES (1, ?1, 'first')",
                rusqlite::params![bytes.as_slice()],
            )
            .expect("insert blob");
        connection
            .execute(
                "INSERT INTO blob_kv (k, data) VALUES (?1, ?2)",
                rusqlite::params!["键一", kv_bytes.as_slice()],
            )
            .expect("insert without-rowid blob");
    });
    let source = source_for(&path, ViewMode::MainWithWal);
    let dataset = DatasetId::new("blobs");
    let page = source
        .fetch_page(&dataset, None, 10, &[], None, None)
        .expect("fetch blob page");
    assert_eq!(page.rows.len(), 1);
    let row = &page.rows[0];
    let preview: String = bytes[..32].iter().map(|byte| format!("{byte:02x}")).collect();
    match &row.values[1] {
        CellValue::BlobRef { id, len, preview_hex } => {
            assert_eq!(id.as_str(), "sqlite:blobs:1:data");
            assert_eq!(*len, 200);
            assert_eq!(preview_hex, &preview);
            assert_eq!(source.blob_size(id).expect("blob_size"), 200);
            assert_eq!(
                source.read_blob(id, 10, 25).expect("read slice"),
                bytes[10..35]
            );
            assert_eq!(source.read_blob(id, 0, 0).expect("zero len"), Vec::<u8>::new());
            assert_eq!(
                source.read_blob(id, 190, 32).expect("tail slice"),
                bytes[190..200]
            );
        }
        other => panic!("expected BlobRef, got {other:?}"),
    }
    assert!(matches!(row.values[2], CellValue::Text(ref text) if text == "first"));
    assert!(matches!(row.values[0], CellValue::Int(1)));

    let kv_dataset = DatasetId::new("blob_kv");
    let kv_page = source
        .fetch_page(&kv_dataset, None, 10, &[], None, None)
        .expect("fetch kv blob page");
    let kv_id = match &kv_page.rows[0].values[1] {
        CellValue::BlobRef { id, .. } => id.clone(),
        other => panic!("expected BlobRef, got {other:?}"),
    };
    assert_eq!(source.blob_size(&kv_id).expect("kv blob_size"), 40);
    assert_eq!(
        source.read_blob(&kv_id, 5, 12).expect("kv slice"),
        kv_bytes[5..17]
    );

    let missing = BlobRefId::new("sqlite:blobs:999:data");
    assert!(matches!(
        source.read_blob(&missing, 0, 4),
        Err(ServiceError::NotFound(_))
    ));
}

#[test]
fn unicode_and_quoted_identifiers_are_validated_not_interpolated() {
    let payload = b"quoted-blob";
    let (_temp, path) = build_db(|connection| {
        connection
            .execute_batch(
                "CREATE TABLE \"用户 表\"\"x\" (\
                   \"发送 时间\" TEXT, \
                   \"引号\"\"列\" INTEGER, \
                   \"blob; --\" BLOB\
                 );",
            )
            .expect("create quoted table");
        connection
            .execute(
                "INSERT INTO \"用户 表\"\"x\" (\"发送 时间\", \"引号\"\"列\", \"blob; --\") \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params!["你好", 42i64, payload.as_slice()],
            )
            .expect("insert quoted row");
    });
    let source = source_for(&path, ViewMode::MainWithWal);
    let datasets = source.list_datasets().expect("list datasets");
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0].name, "用户 表\"x");
    assert_eq!(dataset_kind(&datasets, "用户 表\"x"), DatasetKind::Table);

    let dataset = DatasetId::new("用户 表\"x");
    let schema = source.schema(&dataset).expect("quoted schema");
    let field_names: Vec<&str> = schema.fields.iter().map(|field| field.name.as_str()).collect();
    assert_eq!(
        field_names,
        vec!["发送 时间", "引号\"列", "blob; --"]
    );
    assert_eq!(schema.fields[0].storage_affinity, "TEXT");
    assert_eq!(schema.fields[1].storage_affinity, "INTEGER");
    assert_eq!(schema.fields[2].storage_affinity, "BLOB");

    let page = source
        .fetch_page(&dataset, None, 10, &[], None, None)
        .expect("fetch quoted page");
    assert_eq!(page.rows.len(), 1);
    assert!(matches!(page.rows[0].values[0], CellValue::Text(ref text) if text == "你好"));
    assert!(matches!(page.rows[0].values[1], CellValue::Int(42)));
    let blob_id = match &page.rows[0].values[2] {
        CellValue::BlobRef { id, .. } => id.clone(),
        other => panic!("expected BlobRef, got {other:?}"),
    };
    assert_eq!(
        source.read_blob(&blob_id, 0, payload.len()).expect("read quoted blob"),
        payload
    );

    let sort = [SortSpec {
        field: "发送 时间".to_string(),
        dir: SortDir::Desc,
    }];
    let sorted = source
        .fetch_page(&dataset, None, 10, &sort, None, None)
        .expect("sort quoted column");
    assert_eq!(sorted.rows.len(), 1);

    let injection_dataset = DatasetId::new("用户 表\"x; DROP TABLE \"用户 表\"\"x\"; --");
    assert!(matches!(
        source.schema(&injection_dataset),
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        source.count_rows(&injection_dataset, None, None),
        Err(ServiceError::NotFound(_))
    ));
    let injection_sort = [SortSpec {
        field: "发送 时间; DROP TABLE \"用户 表\"\"x\"".to_string(),
        dir: SortDir::Asc,
    }];
    assert!(matches!(
        source.fetch_page(&dataset, None, 10, &injection_sort, None, None),
        Err(ServiceError::InvalidArgument(_))
    ));

    assert_eq!(source.count_rows(&dataset, None, None).expect("count").exact, Some(1));
    let after = source
        .fetch_page(&dataset, None, 10, &[], None, None)
        .expect("table still intact");
    assert_eq!(after.rows.len(), 1);
}

#[test]
fn immutable_uri_encodes_special_characters_and_opens_unicode_paths() {
    let uri = build_immutable_uri(Path::new("dir/a%b?c#d 中文.db"));
    assert_eq!(
        uri,
        "file:dir/a%25b%3Fc%23d%20%E4%B8%AD%E6%96%87.db?immutable=1"
    );

    let temp = tempdir().expect("tempdir");
    let path = temp
        .path()
        .join("b%25 #中文.db");
    let writer = Connection::open(&path).expect("open special path");
    writer
        .execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1), (2);")
        .expect("setup special path");
    drop(writer);
    let source = source_for(&path, ViewMode::MainOnly);
    assert_eq!(
        source.count_rows(&DatasetId::new("t"), None, None).expect("count").exact,
        Some(2)
    );
}

#[test]
fn cancelled_flag_interrupts_fetch_and_count() {
    let (_temp, path) = build_db(|connection| {
        connection
            .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
            .expect("setup");
    });
    let source = source_for(&path, ViewMode::MainWithWal);
    let dataset = DatasetId::new("t");
    let flag = Arc::new(AtomicBool::new(true));
    assert!(flag.load(Ordering::Relaxed));
    assert!(matches!(
        source.fetch_page(&dataset, None, 10, &[], Some(Arc::clone(&flag)), None),
        Err(ServiceError::Cancelled(_))
    ));
    assert!(matches!(
        source.count_rows(&dataset, Some(Arc::clone(&flag)), None),
        Err(ServiceError::Cancelled(_))
    ));
    flag.store(false, Ordering::Relaxed);
    assert_eq!(
        source
            .fetch_page(&dataset, None, 10, &[], Some(Arc::clone(&flag)), None)
            .expect("fetch after clearing cancel")
            .rows
            .len(),
        1
    );
}

#[cfg(feature = "sqlcipher")]
#[test]
fn sqlcipher_open_decrypts_read_only_and_rejects_wrong_key() {
    use forensic_db_service::SqlCipherParams;

    let temp = tempdir().expect("tempdir");
    let db_path = temp.path().join("encrypted_v4.db");
    {
        let writer = Connection::open(&db_path).expect("create sqlcipher db");
        writer
            .execute_batch(
                "PRAGMA key = 'super-secret-passphrase';
                 PRAGMA cipher_compatibility = 4;
                 CREATE TABLE vault (id INTEGER PRIMARY KEY, secret TEXT);
                 INSERT INTO vault (secret) VALUES ('TOP_SECRET_RECORD_42');",
            )
            .expect("setup sqlcipher");
    }
    let orig_bytes = std::fs::read(&db_path).expect("read original encrypted bytes");
    assert!(
        !orig_bytes.starts_with(b"SQLite format 3\0"),
        "encrypted SQLCipher file must not start with plaintext SQLite header"
    );

    // Wrong key must fail cleanly.
    let wrong_params = SqlCipherParams {
        key: "wrong-key".to_string(),
        key_is_raw_hex: false,
        cipher_compatibility: Some(4),
        cipher_page_size: Some(4096),
        kdf_iter: Some(256_000),
        hmac_algorithm: None,
        kdf_algorithm: None,
    };
    let wrong_err = SqliteSource::open_sqlcipher(
        SourceId::new("sc-wrong"),
        &db_path,
        ViewMode::MainWithWal,
        &wrong_params,
    );
    assert!(wrong_err.is_err(), "wrong SQLCipher key must fail");

    // Correct key opens read-only, queries data, and blocks writes via authorizer.
    let ok_params = SqlCipherParams {
        key: "super-secret-passphrase".to_string(),
        key_is_raw_hex: false,
        cipher_compatibility: Some(4),
        cipher_page_size: Some(4096),
        kdf_iter: Some(256_000),
        hmac_algorithm: None,
        kdf_algorithm: None,
    };
    let source = SqliteSource::open_sqlcipher(
        SourceId::new("sc-ok"),
        &db_path,
        ViewMode::MainWithWal,
        &ok_params,
    )
    .expect("open sqlcipher with valid key");
    let res = source
        .execute_readonly_sql("SELECT secret FROM vault", 10)
        .expect("query decrypted table");
    assert_eq!(res.rows.len(), 1);
    assert!(matches!(
        &res.rows[0].values[0],
        CellValue::Text(t) if t == "TOP_SECRET_RECORD_42"
    ));

    // V3-06: SQLCipher source must have a dedicated count connection and support isolated counting.
    assert!(
        source.has_dedicated_count_connection(),
        "SQLCipher source must open a dedicated count connection"
    );
    let cnt = source
        .count_rows(&DatasetId::new("vault"), None, None)
        .expect("count_rows on sqlcipher count connection");
    assert_eq!(cnt.exact, Some(1));
    let count_page = source
        .fetch_page_on_count_connection(&DatasetId::new("vault"), None, 10, &[], None, None)
        .expect("fetch_page_on_count_connection on sqlcipher");
    assert_eq!(count_page.rows.len(), 1);

    // R2-05: Invalid hmac_algorithm / kdf_algorithm must be rejected by whitelist.
    let bad_algo = SqlCipherParams {
        hmac_algorithm: Some("HMAC_MD5; DROP TABLE vault".to_string()),
        ..ok_params.clone()
    };
    let bad_algo_err = SqliteSource::open_sqlcipher(
        SourceId::new("sc-bad-algo"),
        &db_path,
        ViewMode::MainWithWal,
        &bad_algo,
    );
    assert!(
        matches!(bad_algo_err, Err(ServiceError::InvalidArgument(_))),
        "unsupported hmac_algorithm must be rejected"
    );

    // Explicit valid SQLCipher 4 algorithms (HMAC_SHA512 + PBKDF2_HMAC_SHA512) must succeed.
    let algo_params = SqlCipherParams {
        hmac_algorithm: Some("HMAC_SHA512".to_string()),
        kdf_algorithm: Some("PBKDF2_HMAC_SHA512".to_string()),
        ..ok_params.clone()
    };
    let algo_src = SqliteSource::open_sqlcipher(
        SourceId::new("sc-algo"),
        &db_path,
        ViewMode::MainWithWal,
        &algo_params,
    )
    .expect("valid SQLCipher 4 algorithm params must open cleanly");
    assert!(algo_src.has_dedicated_count_connection());
    drop(algo_src);

    // Write statement must be denied by read-only authorizer installed after decryption.
    let write_err = source.execute_readonly_sql("DELETE FROM vault", 10);
    assert!(write_err.is_err(), "write must be denied on decrypted SQLCipher source");

    drop(source);
    assert_eq!(
        std::fs::read(&db_path).expect("re-read original"),
        orig_bytes,
        "original SQLCipher file bytes must remain untouched"
    );
}

#[test]
fn v3_05_readonly_sql_deadline_interrupts_slow_recursive_query_and_lock_wait() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("slow_sql.db");
    {
        let conn = Connection::open(&db_path).expect("create db");
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
            .expect("seed");
    }

    let source = Arc::new(
        SqliteSource::open(SourceId::new("slow-sql"), &db_path, ViewMode::MainWithWal)
            .expect("open"),
    );

    // 1. Real slow recursive SQLite CTE must be interrupted promptly by deadline.
    let started = Instant::now();
    let deadline = started + Duration::from_millis(150);
    let err = source
        .execute_readonly_sql_with_options(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 50000000) SELECT sum(x) FROM cnt",
            10,
            64,
            Some(deadline),
        )
        .unwrap_err();
    assert!(
        matches!(err, ServiceError::Cancelled(_)),
        "expected Cancelled/interrupted on slow SQL, got: {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "slow SQL was not interrupted promptly: {:?}",
        started.elapsed()
    );

    // Subsequent normal query must still succeed (progress handler properly reset).
    let ok = source
        .execute_readonly_sql("SELECT id FROM t", 10)
        .expect("subsequent normal query must succeed");
    assert_eq!(ok.rows.len(), 1);

    // 2. While another thread deterministically holds the main connection lock, a second call
    //    with a short deadline must time out waiting for the connection lock instead of hanging.
    let (tx_locked, rx_locked) = std::sync::mpsc::channel();
    let (tx_release, rx_release) = std::sync::mpsc::channel::<()>();
    let bg_src = Arc::clone(&source);
    let handle = std::thread::spawn(move || {
        let _guard = bg_src.lock_connection_for_test();
        let _ = tx_locked.send(());
        let _ = rx_release.recv();
    });
    rx_locked
        .recv()
        .expect("background thread must acquire the connection lock");
    let lock_started = Instant::now();
    let lock_err = source
        .execute_readonly_sql_with_options(
            "SELECT id FROM t",
            10,
            64,
            Some(lock_started + Duration::from_millis(80)),
        )
        .unwrap_err();
    match &lock_err {
        ServiceError::Cancelled(msg) => assert!(
            !msg.contains("before start"),
            "expected lock-wait deadline timeout, got: {msg}"
        ),
        other => panic!("expected Cancelled when waiting on busy connection lock, got: {other:?}"),
    }
    let elapsed = lock_started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(50) && elapsed < Duration::from_millis(400),
        "lock wait timeout must happen between 50ms and 400ms, got: {elapsed:?}"
    );
    let _ = tx_release.send(());
    let _ = handle.join();
    let after = source
        .execute_readonly_sql("SELECT id FROM t", 10)
        .expect("subsequent normal query must succeed after lock release");
    assert_eq!(after.rows.len(), 1);
}
