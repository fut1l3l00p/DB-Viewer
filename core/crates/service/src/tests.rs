use std::collections::BTreeMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Serialize;
use ts_rs::TS;

use crate::*;

fn assert_json_roundtrip<T>(value: &T, expected_json: Option<&str>)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let json = serde_json::to_string(value).expect("serialize");
    if let Some(expected) = expected_json {
        assert_eq!(json, expected);
    }
    let decoded: T = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(&decoded, value);
}

#[test]
fn cell_value_tagged_json_roundtrip() {
    let values = vec![
        (CellValue::Null, Some(r#"{"kind":"Null"}"#)),
        (CellValue::Int(-42), Some(r#"{"kind":"Int","value":-42}"#)),
        (
            CellValue::Float(1.5),
            Some(r#"{"kind":"Float","value":1.5}"#),
        ),
        (
            CellValue::Text("你好".to_string()),
            Some(r#"{"kind":"Text","value":"你好"}"#),
        ),
        (
            CellValue::BlobRef {
                id: BlobRefId::new("blob-1"),
                len: 7,
                preview_hex: "deadbeef".to_string(),
            },
            Some(r#"{"kind":"BlobRef","value":{"id":"blob-1","len":7,"preview_hex":"deadbeef"}}"#),
        ),
    ];
    for (value, expected) in values {
        assert_json_roundtrip(&value, expected);
    }
}

#[test]
fn page_result_row_data_roundtrip() {
    let page = PageResult::<RowData> {
        rows: vec![RowData {
            rowid: Some(1),
            values: vec![
                CellValue::Int(1),
                CellValue::Text("Alice".to_string()),
                CellValue::Null,
            ],
        }],
        next_cursor: Some("opaque-cursor".to_string()),
        has_more: true,
        total_estimate: Some(1_000_000),
        type_mismatch_count: 0,
    };
    assert_json_roundtrip(&page, None);
}

#[test]
fn service_error_tagged_json_roundtrip() {
    let errors = [
        ServiceError::InvalidArgument("bad offset".to_string()),
        ServiceError::NotFound("dataset missing".to_string()),
        ServiceError::PermissionDenied("denied".to_string()),
        ServiceError::Unsupported("unsupported".to_string()),
        ServiceError::Cancelled("cancelled".to_string()),
        ServiceError::Timeout("timed out".to_string()),
        ServiceError::Busy("busy".to_string()),
        ServiceError::Corrupt("corrupt".to_string()),
        ServiceError::Io("io".to_string()),
        ServiceError::Serialization("serde".to_string()),
        ServiceError::Plugin("plugin crashed".to_string()),
        ServiceError::Internal("internal".to_string()),
    ];
    for error in errors {
        let json = serde_json::to_string(&error).expect("serialize error");
        assert!(json.starts_with(r#"{"kind":""#), "{json}");
        let decoded: ServiceError = serde_json::from_str(&json).expect("deserialize error");
        assert_eq!(decoded, error);
    }
    assert_json_roundtrip(
        &ServiceError::InvalidArgument("bad".to_string()),
        Some(r#"{"kind":"InvalidArgument","message":"bad"}"#),
    );
}

#[test]
fn byte_search_mode_roundtrip() {
    let modes = [
        ByteSearchMode::Text {
            pattern: "密码".to_string(),
            encodings: vec!["utf-8".to_string(), "utf-16le".to_string()],
            ascii_case_insensitive: true,
        },
        ByteSearchMode::HexPattern {
            pattern: "de ad ?? ef".to_string(),
        },
        ByteSearchMode::ByteRegex {
            pattern: "de[0-9a-f]{2}".to_string(),
            max_match_len: 4096,
        },
    ];
    for mode in modes {
        assert_json_roundtrip(&mode, None);
    }
}

#[test]
fn core_dtos_roundtrip() {
    let capabilities = Capabilities {
        read_only: true,
        can_write: false,
        supports_wal_views: true,
        supports_sqlcipher: false,
    };
    assert_json_roundtrip(&capabilities, None);

    let open_modes = [
        OpenMode::WorkingCopy {
            copy_dir: Some("work/abc".to_string()),
        },
        OpenMode::ZeroCopyImmutable,
    ];
    for mode in open_modes {
        assert_json_roundtrip(&mode, None);
    }

    for view in [
        ViewMode::MainWithWal,
        ViewMode::MainOnly,
        ViewMode::WalFrames,
    ] {
        assert_json_roundtrip(&view, None);
    }

    for state in [
        HashState::Pending,
        HashState::Computing { progress: 0.5 },
        HashState::Ready {
            sha256: "a".repeat(64),
        },
        HashState::Failed {
            error: "boom".to_string(),
        },
    ] {
        assert_json_roundtrip(&state, None);
    }

    let source = SourceInfo {
        id: SourceId::new("src-1"),
        path: "evidence/sample.db".to_string(),
        name: "sample.db".to_string(),
        size_bytes: 4096,
        mtime_unix_ms: Some(1_735_689_600_000),
        sha256: Some("b".repeat(64)),
        hash_state: HashState::Ready {
            sha256: "b".repeat(64),
        },
        format: "sqlite".to_string(),
        view_mode: ViewMode::MainWithWal,
        read_only: true,
        working_copy_dir: Some("work/b".to_string()),
        capabilities: capabilities.clone(),
        detection: None,
        parser_capabilities: None,
        companions: Vec::new(),
        wal_size_bytes: None,
        sibling_dbs: Vec::new(),
    };
    assert_json_roundtrip(&source, None);

    let report = VerifyReport {
        source_id: SourceId::new("src-1"),
        ok: true,
        recorded_sha256: Some("b".repeat(64)),
        current_sha256: Some("b".repeat(64)),
        hash_matches: Some(true),
        mtime_unchanged: true,
        warnings: vec!["atime may change".to_string()],
    };
    assert_json_roundtrip(&report, None);

    let kinds = [
        DatasetKind::Table,
        DatasetKind::View,
        DatasetKind::WithoutRowidTable,
        DatasetKind::PlistRoot,
        DatasetKind::RawHex,
        DatasetKind::ProfileDataset,
        DatasetKind::PluginDataset,
    ];
    for kind in kinds {
        assert_json_roundtrip(&kind, None);
    }

    let summary = DatasetSummary {
        id: DatasetId::new("ds-1"),
        source_id: SourceId::new("src-1"),
        name: "messages".to_string(),
        kind: DatasetKind::Table,
        row_count_estimate: Some(42),
    };
    assert_json_roundtrip(&summary, None);

    let field = FieldSchema {
        name: "send time".to_string(),
        declared_type: "INTEGER".to_string(),
        storage_affinity: "INTEGER".to_string(),
        semantic: Some(FieldSemantic {
            kind: "timestamp".to_string(),
            epoch: Some("unix_s".to_string()),
            translatable: false,
        }),
        pushdown: true,
    };
    assert_json_roundtrip(&field, None);

    let schema = DatasetSchema {
        source_id: SourceId::new("src-1"),
        dataset_id: DatasetId::new("ds-1"),
        fields: vec![field],
        rowid_column: Some("rowid".to_string()),
        primary_key: vec!["id".to_string()],
    };
    assert_json_roundtrip(&schema, None);

    let request = QueryRequest {
        source_id: SourceId::new("src-1"),
        dataset_id: DatasetId::new("ds-1"),
        filter: Some(r#"from contains "Alice""#.to_string()),
        sort: vec![SortSpec {
            field: "id".to_string(),
            dir: SortDir::Desc,
        }],
        page_size: Some(100),
        tz_offset_secs: Some(28_800),
    };
    assert_json_roundtrip(&request, None);

    for dir in [SortDir::Asc, SortDir::Desc] {
        assert_json_roundtrip(&dir, None);
    }

    let count = CountResult {
        exact: None,
        estimate: 999,
        is_exact: false,
    };
    assert_json_roundtrip(&count, None);

    let diagnostic = FilterDiagnostic {
        message: "unexpected token".to_string(),
        span_start: 5,
        span_end: 6,
    };
    assert_json_roundtrip(&diagnostic, None);

    let validation = FilterValidation {
        valid: false,
        pushdown_supported: false,
        diagnostics: vec![diagnostic],
    };
    assert_json_roundtrip(&validation, None);

    for target in [
        RawTarget::SourceMain(SourceId::new("src-1")),
        RawTarget::SourceWal(SourceId::new("src-1")),
        RawTarget::Blob(BlobRefId::new("blob-1")),
    ] {
        assert_json_roundtrip(&target, None);
    }

    let hit = ByteSearchHit {
        offset: 128,
        len: 4,
        encoding: Some("utf-8".to_string()),
        preview_hex: "61626364".to_string(),
        region: Some("active_record".to_string()),
        wal_frame: Some(2),
        page_number: Some(7),
        table_name: Some("assets".to_string()),
    };
    assert_json_roundtrip(&hit, None);

    for format in [ExportFormat::Csv, ExportFormat::JsonLines] {
        assert_json_roundtrip(&format, None);
    }
    for mode in [
        BlobExportMode::Hex,
        BlobExportMode::Base64,
        BlobExportMode::Skip,
    ] {
        assert_json_roundtrip(&mode, None);
    }

    let options = ExportOptions {
        output_path: Some("out.csv".to_string()),
        include_metadata_header: true,
        include_decoded_timestamps: true,
        timezone: "UTC+8".to_string(),
        blob_mode: BlobExportMode::Hex,
        limit: None,
    };
    assert_json_roundtrip(&options, None);

    let result = ExportResult {
        path: "out.csv".to_string(),
        format: ExportFormat::Csv,
        row_count: 12,
        bytes_written: 2048,
        sha256: Some("c".repeat(64)),
        meta_path: Some("out.csv.meta.json".to_string()),
    };
    assert_json_roundtrip(&result, None);

    let mut meta = BTreeMap::new();
    meta.insert("filter".to_string(), "id == 1".to_string());
    let event = SessionEvent {
        ts_utc: "2026-12-15T00:00:00Z".to_string(),
        source_id: Some(SourceId::new("src-1")),
        kind: "open".to_string(),
        meta,
        prev_sha256: None,
        entry_sha256: None,
    };
    assert_json_roundtrip(&event, None);

    let locate = LocateResult {
        offset: 4096,
        page: 1,
        page_size: 4096,
        kind: "table_leaf".to_string(),
        table: Some("messages".to_string()),
        rowid: Some(7),
        region: Some(RegionSpan {
            kind: "active_record".to_string(),
            offset: 4000,
            len: 96,
            label: Some("cell".to_string()),
        }),
        description: Some("messages row 7".to_string()),
    };
    assert_json_roundtrip(&locate, None);

    let span = RegionSpan {
        kind: "freelist".to_string(),
        offset: 8192,
        len: 4096,
        label: None,
    };
    assert_json_roundtrip(&span, None);

    let node = DecodeNode {
        kind: "gzip".to_string(),
        label: "body".to_string(),
        offset: 0,
        len: 128,
        preview: Some("1f8b".to_string()),
        value: None,
        children: vec![DecodeNode {
            kind: "protobuf".to_string(),
            label: "field 3".to_string(),
            offset: 0,
            len: 64,
            preview: None,
            value: Some("hello".to_string()),
            children: Vec::new(),
        }],
    };
    assert_json_roundtrip(&node, None);
}

#[test]
fn ids_serialize_transparently() {
    assert_json_roundtrip(&SourceId::new("abc"), Some(r#""abc""#));
    assert_json_roundtrip(&DatasetId::new("tbl"), Some(r#""tbl""#));
    assert_json_roundtrip(&QueryId::new("q-1"), Some(r#""q-1""#));
    assert_json_roundtrip(&SearchId::new("s-1"), Some(r#""s-1""#));
    assert_json_roundtrip(&BlobRefId::new("b-1"), Some(r#""b-1""#));
}

fn temp_export_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "futileviewer-service-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn ts_rs_exports_all_dtos_without_errors() {
    let dir = temp_export_dir("ts");
    fs::create_dir_all(&dir).expect("create temp export dir");

    macro_rules! export {
        ($ty:ty) => {{
            <$ty>::export_all_to(&dir)
                .unwrap_or_else(|e| panic!("ts-rs export failed for {}: {e}", stringify!($ty)));
        }};
    }

    export!(SourceId);
    export!(DatasetId);
    export!(QueryId);
    export!(SearchId);
    export!(BlobRefId);
    export!(Capabilities);
    export!(OpenMode);
    export!(ViewMode);
    export!(HashState);
    export!(SourceInfo);
    export!(VerifyReport);
    export!(DatasetKind);
    export!(DatasetSummary);
    export!(FieldSemantic);
    export!(FieldSchema);
    export!(DatasetSchema);
    export!(CellValue);
    export!(RowData);
    export!(SortDir);
    export!(SortSpec);
    export!(QueryRequest);
    export!(PageResult<RowData>);
    export!(PageResult<ByteSearchHit>);
    export!(CountResult);
    export!(FilterDiagnostic);
    export!(FilterValidation);
    export!(RawTarget);
    export!(ByteSearchMode);
    export!(ByteSearchHit);
    export!(ExportFormat);
    export!(BlobExportMode);
    export!(ExportOptions);
    export!(ExportResult);
    export!(SessionEvent);
    export!(LocateResult);
    export!(RegionSpan);
    export!(TreeNode);
    export!(DecodeNode);
    export!(ServiceError);

    let mut files: Vec<_> = fs::read_dir(&dir)
        .expect("read temp export dir")
        .map(|entry| entry.expect("entry").path())
        .collect();
    files.sort();
    assert!(!files.is_empty(), "ts-rs produced no files");

    let cell_ts =
        fs::read_to_string(dir.join("CellValue.ts")).expect("CellValue.ts should be exported");
    assert!(cell_ts.contains(r#""kind": "Null""#), "{cell_ts}");
    assert!(cell_ts.contains(r#""kind": "BlobRef""#), "{cell_ts}");

    let error_ts = fs::read_to_string(dir.join("ServiceError.ts"))
        .expect("ServiceError.ts should be exported");
    assert!(error_ts.contains("InvalidArgument"), "{error_ts}");

    let source_id_ts =
        fs::read_to_string(dir.join("SourceId.ts")).expect("SourceId.ts should be exported");
    assert!(
        source_id_ts.contains("export type SourceId = string;"),
        "{source_id_ts}"
    );

    let _ = fs::remove_dir_all(&dir);
}
