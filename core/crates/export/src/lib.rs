//! Export of query result rows to CSV and JSON Lines with provenance metadata.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use chrono::{FixedOffset, SecondsFormat, TimeZone, Utc};
use forensic_db_service::{
    BlobExportMode, BlobRefId, CellValue, DatasetSchema, ExportFormat, ExportOptions,
    ExportResult, FieldSchema, RowData, ServiceError, SortSpec, ViewMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Provenance record accompanying every export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportProvenance {
    pub original_path: String,
    pub sha256: Option<String>,
    pub view_mode: ViewMode,
    pub dataset: String,
    pub filter: Option<String>,
    pub sort: Vec<SortSpec>,
    pub tz_offset_secs: i32,
    pub exported_at_utc: String,
    pub tool_version: String,
    pub row_count: u64,
}

fn is_timestamp_field(field: &FieldSchema) -> bool {
    field
        .semantic
        .as_ref()
        .is_some_and(|semantic| semantic.kind.eq_ignore_ascii_case("timestamp"))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        value.to_string()
    }
}

fn render_csv_raw<F>(
    value: Option<&CellValue>,
    blob_mode: &BlobExportMode,
    read_blob: &F,
) -> Result<String, ServiceError>
where
    F: Fn(&BlobRefId) -> Result<Vec<u8>, ServiceError>,
{
    match value {
        None | Some(CellValue::Null) => Ok(String::new()),
        Some(CellValue::Int(v)) => Ok(v.to_string()),
        Some(CellValue::Float(v)) => Ok(v.to_string()),
        Some(CellValue::Text(s)) => Ok(s.clone()),
        Some(CellValue::BlobRef { id, .. }) => match blob_mode {
            BlobExportMode::Hex => Ok(bytes_to_hex(&read_blob(id)?)),
            BlobExportMode::Base64 => {
                Ok(base64::engine::general_purpose::STANDARD.encode(read_blob(id)?))
            }
            BlobExportMode::Skip => Ok(String::new()),
        },
    }
}

fn render_json_raw<F>(
    value: Option<&CellValue>,
    blob_mode: &BlobExportMode,
    read_blob: &F,
) -> Result<Value, ServiceError>
where
    F: Fn(&BlobRefId) -> Result<Vec<u8>, ServiceError>,
{
    match value {
        None | Some(CellValue::Null) => Ok(Value::Null),
        Some(CellValue::Int(v)) => Ok(Value::from(*v)),
        Some(CellValue::Float(v)) => {
            if v.is_finite() {
                Ok(Value::from(*v))
            } else {
                Ok(Value::String(v.to_string()))
            }
        }
        Some(CellValue::Text(s)) => Ok(Value::String(s.clone())),
        Some(CellValue::BlobRef { id, .. }) => match blob_mode {
            BlobExportMode::Hex => Ok(Value::String(bytes_to_hex(&read_blob(id)?))),
            BlobExportMode::Base64 => Ok(Value::String(
                base64::engine::general_purpose::STANDARD.encode(read_blob(id)?),
            )),
            BlobExportMode::Skip => Ok(Value::Null),
        },
    }
}

#[derive(Debug, Clone, Copy)]
enum EpochKind {
    UnixSec,
    UnixMs,
    UnixUs,
    UnixNs,
    CocoaSec,
    WebKitUs,
    Filetime,
    DotNetTicks,
    HfsSec,
}

fn parse_epoch(name: Option<&str>) -> Option<EpochKind> {
    let normalized = name.unwrap_or("unix_s").trim().to_ascii_lowercase();
    match normalized.as_str() {
        "unix_s" | "unix" | "unix_sec" | "unix_seconds" | "unixsec" => {
            Some(EpochKind::UnixSec)
        }
        "unix_ms" | "unix_millis" | "unixmillis" => Some(EpochKind::UnixMs),
        "unix_us" | "unix_micros" | "unixmicros" => Some(EpochKind::UnixUs),
        "unix_ns" | "unix_nanos" | "unixnanos" => Some(EpochKind::UnixNs),
        "cocoa_s" | "cocoa" | "cocoa_sec" | "cocoa_seconds" | "mac_absolute" => {
            Some(EpochKind::CocoaSec)
        }
        "webkit_us" | "webkit" | "chrome_us" => Some(EpochKind::WebKitUs),
        "windows_filetime" | "filetime" | "windows" => Some(EpochKind::Filetime),
        "dotnet_ticks" | "dotnet" | "ticks" => Some(EpochKind::DotNetTicks),
        "hfs_plus_s" | "hfs" | "hfs_plus" => Some(EpochKind::HfsSec),
        _ => None,
    }
}

fn epoch_scale_and_offset(epoch: EpochKind) -> (i128, i128) {
    const NS_PER_SEC: i128 = 1_000_000_000;
    match epoch {
        EpochKind::UnixSec => (NS_PER_SEC, 0),
        EpochKind::UnixMs => (1_000_000, 0),
        EpochKind::UnixUs => (1_000, 0),
        EpochKind::UnixNs => (1, 0),
        EpochKind::CocoaSec => (NS_PER_SEC, 978_307_200 * NS_PER_SEC),
        EpochKind::WebKitUs => (1_000, -11_644_473_600 * NS_PER_SEC),
        EpochKind::Filetime => (100, -11_644_473_600 * NS_PER_SEC),
        EpochKind::DotNetTicks => (100, -621_355_968_000_000_000_i128 * 100),
        EpochKind::HfsSec => (NS_PER_SEC, -2_082_844_800_i128 * NS_PER_SEC),
    }
}

fn value_as_nanos(value: &CellValue, epoch: EpochKind) -> Option<i128> {
    let (scale, offset) = epoch_scale_and_offset(epoch);
    match value {
        CellValue::Int(v) => Some((*v as i128) * scale + offset),
        CellValue::Float(v) => {
            if !v.is_finite() {
                return None;
            }
            Some((*v * scale as f64) as i128 + offset)
        }
        CellValue::Text(s) => {
            let text = s.trim();
            if text.is_empty() {
                return None;
            }
            if let Ok(int_val) = text.parse::<i128>() {
                return Some(int_val * scale + offset);
            }
            let float_val = text.parse::<f64>().ok()?;
            if !float_val.is_finite() {
                return None;
            }
            Some((float_val * scale as f64) as i128 + offset)
        }
        CellValue::Null | CellValue::BlobRef { .. } => None,
    }
}

fn decode_timestamp(
    value: Option<&CellValue>,
    field: &FieldSchema,
    tz_offset_secs: i32,
) -> Option<String> {
    let value = value?;
    let semantic = field.semantic.as_ref()?;
    if !semantic.kind.eq_ignore_ascii_case("timestamp") {
        return None;
    }
    let epoch = parse_epoch(semantic.epoch.as_deref())?;
    let nanos = value_as_nanos(value, epoch)?;
    let secs = nanos.div_euclid(1_000_000_000);
    let subsec = nanos.rem_euclid(1_000_000_000) as u32;
    let secs_i64 = i64::try_from(secs).ok()?;
    let utc = Utc.timestamp_opt(secs_i64, subsec).single()?;
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(0).expect("UTC offset is valid"));
    let local = utc.with_timezone(&offset);
    Some(local.to_rfc3339_opts(SecondsFormat::AutoSi, false))
}

/// Export rows to CSV or JSON Lines using the explicitly requested format.
///
/// CSV exports write a `<output_path>.meta.json` provenance sidecar and start
/// with a UTF-8 BOM. JSON Lines exports write a `_meta` provenance object as
/// the first line.
pub fn export_rows<F>(
    output_path: &Path,
    format: ExportFormat,
    schema: &DatasetSchema,
    rows: &[RowData],
    options: &ExportOptions,
    provenance: &ExportProvenance,
    read_blob: F,
) -> Result<ExportResult, ServiceError>
where
    F: Fn(&BlobRefId) -> Result<Vec<u8>, ServiceError>,
{
    let row_limit = options
        .limit
        .map(|limit| rows.len().min(usize::try_from(limit).unwrap_or(usize::MAX)))
        .unwrap_or(rows.len());
    let exported_rows = &rows[..row_limit];

    let (bytes, meta_path): (Vec<u8>, Option<(PathBuf, Vec<u8>)>) = match format {
        ExportFormat::Csv => {
            let mut csv = String::from('\u{FEFF}');
            let mut header: Vec<String> = Vec::new();
            for field in &schema.fields {
                header.push(csv_escape(&field.name));
                if is_timestamp_field(field) && options.include_decoded_timestamps {
                    header.push(csv_escape(&format!("{}_decoded", field.name)));
                }
            }
            csv.push_str(&header.join(","));
            csv.push('\n');

            for row in exported_rows {
                let mut cells: Vec<String> = Vec::new();
                for (idx, field) in schema.fields.iter().enumerate() {
                    let value = row.values.get(idx);
                    let raw = render_csv_raw(value, &options.blob_mode, &read_blob)?;
                    cells.push(csv_escape(&raw));
                    if is_timestamp_field(field) && options.include_decoded_timestamps {
                        let decoded = decode_timestamp(value, field, provenance.tz_offset_secs)
                            .unwrap_or_default();
                        cells.push(csv_escape(&decoded));
                    }
                }
                csv.push_str(&cells.join(","));
                csv.push('\n');
            }

            let mut meta_os = output_path.as_os_str().to_os_string();
            meta_os.push(".meta.json");
            let meta_path = PathBuf::from(meta_os);
            let mut meta_bytes = serde_json::to_vec_pretty(provenance)?;
            meta_bytes.push(b'\n');
            (csv.into_bytes(), Some((meta_path, meta_bytes)))
        }
        ExportFormat::JsonLines => {
            let mut out = String::new();
            let meta = serde_json::json!({ "_meta": provenance });
            out.push_str(&serde_json::to_string(&meta)?);
            out.push('\n');

            for row in exported_rows {
                let mut object = Map::new();
                for (idx, field) in schema.fields.iter().enumerate() {
                    let value = row.values.get(idx);
                    let raw = render_json_raw(value, &options.blob_mode, &read_blob)?;
                    object.insert(field.name.clone(), raw);
                    if is_timestamp_field(field) && options.include_decoded_timestamps {
                        let decoded = decode_timestamp(value, field, provenance.tz_offset_secs);
                        let decoded_value = match decoded {
                            Some(text) => Value::String(text),
                            None => Value::Null,
                        };
                        object.insert(format!("{}_decoded", field.name), decoded_value);
                    }
                }
                out.push_str(&serde_json::to_string(&Value::Object(object))?);
                out.push('\n');
            }
            (out.into_bytes(), None)
        }
    };

    atomic_write_bytes(output_path, &bytes)?;
    let meta_out = if let Some((meta_path, meta_bytes)) = meta_path {
        atomic_write_bytes(&meta_path, &meta_bytes)?;
        Some(meta_path.to_string_lossy().to_string())
    } else {
        None
    };
    let bytes_written = bytes.len() as u64;

    Ok(ExportResult {
        path: output_path.to_string_lossy().to_string(),
        format,
        row_count: exported_rows.len() as u64,
        bytes_written,
        sha256: None,
        meta_path: meta_out,
    })
}

fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), ServiceError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(
        ".{file_name}.fdbv-tmp-{}-{nanos}",
        std::process::id()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        std::io::Write::write_all(&mut f, bytes)?;
        let _ = f.sync_all();
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServiceError::Io(format!(
            "failed to write temporary export file {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(first_err) = fs::rename(&tmp_path, target) {
        // On Windows, `rename` fails if destination already exists; retry after removing target.
        if target.exists() && fs::remove_file(target).is_ok() {
            if let Err(second_err) = fs::rename(&tmp_path, target) {
                let _ = fs::remove_file(&tmp_path);
                return Err(ServiceError::Io(format!(
                    "failed to finalize export file {}: {second_err}",
                    target.display()
                )));
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(ServiceError::Io(format!(
                "failed to finalize export file {}: {first_err}",
                target.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensic_db_service::{
        BlobExportMode, CellValue, DatasetId, ExportFormat, ExportOptions, FieldSemantic,
        FieldSchema, RowData, SourceId, SortDir, SortSpec, ViewMode,
    };

    fn schema_with_timestamp() -> DatasetSchema {
        DatasetSchema {
            source_id: SourceId::new("src-1"),
            dataset_id: DatasetId::new("ds-1"),
            fields: vec![
                FieldSchema {
                    name: "id".to_string(),
                    declared_type: "INTEGER".to_string(),
                    storage_affinity: "integer".to_string(),
                    semantic: None,
                    pushdown: true,
                },
                FieldSchema {
                    name: "ts".to_string(),
                    declared_type: "INTEGER".to_string(),
                    storage_affinity: "integer".to_string(),
                    semantic: Some(FieldSemantic {
                        kind: "timestamp".to_string(),
                        epoch: Some("unix_s".to_string()),
                        translatable: false,
                    }),
                    pushdown: true,
                },
                FieldSchema {
                    name: "blob".to_string(),
                    declared_type: "BLOB".to_string(),
                    storage_affinity: "blob".to_string(),
                    semantic: None,
                    pushdown: true,
                },
                FieldSchema {
                    name: "note".to_string(),
                    declared_type: "TEXT".to_string(),
                    storage_affinity: "text".to_string(),
                    semantic: None,
                    pushdown: true,
                },
            ],
            rowid_column: Some("rowid".to_string()),
            primary_key: vec![],
        }
    }

    fn sample_rows() -> Vec<RowData> {
        vec![RowData {
            rowid: Some(1),
            values: vec![
                CellValue::Int(7),
                CellValue::Int(1_704_067_200),
                CellValue::BlobRef {
                    id: BlobRefId::new("blob-1"),
                    len: 4,
                    preview_hex: "0001ff41".to_string(),
                },
                CellValue::Text("a,b \"quoted\"\nline".to_string()),
            ],
        }]
    }

    fn provenance() -> ExportProvenance {
        ExportProvenance {
            original_path: "evidence.db".to_string(),
            sha256: Some("abc123".to_string()),
            view_mode: ViewMode::MainWithWal,
            dataset: "messages".to_string(),
            filter: Some("id > 0".to_string()),
            sort: vec![SortSpec {
                field: "id".to_string(),
                dir: SortDir::Asc,
            }],
            tz_offset_secs: 28_800,
            exported_at_utc: "2026-01-01T00:00:00Z".to_string(),
            tool_version: "0.1.0".to_string(),
            row_count: 1,
        }
    }

    fn options(blob_mode: BlobExportMode) -> ExportOptions {
        ExportOptions {
            output_path: None,
            include_metadata_header: false,
            include_decoded_timestamps: true,
            timezone: "UTC+8".to_string(),
            blob_mode,
            limit: None,
        }
    }

    #[test]
    fn csv_has_bom_escaping_meta_and_decoded_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.csv");
        let blob = vec![0x00, 0x01, 0xFF, 0x41];
        let result = export_rows(
            &out,
            ExportFormat::Csv,
            &schema_with_timestamp(),
            &sample_rows(),
            &options(BlobExportMode::Hex),
            &provenance(),
            |_| Ok(blob.clone()),
        )
        .unwrap();

        assert_eq!(result.format, ExportFormat::Csv);
        assert_eq!(result.row_count, 1);
        let raw = fs::read(&out).unwrap();
        assert!(raw.starts_with(&[0xEF, 0xBB, 0xBF]));
        let text = String::from_utf8(raw[3..].to_vec()).unwrap();
        let expected = concat!(
            "id,ts,ts_decoded,blob,note\n",
            "7,1704067200,2024-01-01T08:00:00+08:00,0001ff41,",
            "\"a,b \"\"quoted\"\"\nline\"\n"
        );
        assert_eq!(text, expected);

        let meta_path = out.with_file_name("out.csv.meta.json");
        assert_eq!(
            result.meta_path.as_deref(),
            Some(meta_path.to_string_lossy().as_ref())
        );
        let meta_text = fs::read_to_string(&meta_path).unwrap();
        let parsed: ExportProvenance = serde_json::from_str(&meta_text).unwrap();
        assert_eq!(parsed.original_path, "evidence.db");
        assert_eq!(parsed.tz_offset_secs, 28_800);
        assert_eq!(parsed.row_count, 1);
        assert_eq!(parsed.view_mode, ViewMode::MainWithWal);
    }

    #[test]
    fn jsonl_has_meta_first_line_and_rows() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.jsonl");
        let blob = vec![0x00, 0x01, 0x02, 0x03];
        let result = export_rows(
            &out,
            ExportFormat::JsonLines,
            &schema_with_timestamp(),
            &sample_rows(),
            &options(BlobExportMode::Base64),
            &provenance(),
            |_| Ok(blob.clone()),
        )
        .unwrap();

        assert_eq!(result.format, ExportFormat::JsonLines);
        assert_eq!(result.row_count, 1);
        assert!(result.meta_path.is_none());
        let text = fs::read_to_string(&out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);

        let meta: Value = serde_json::from_str(lines[0]).unwrap();
        let meta_obj = meta.get("_meta").unwrap();
        assert_eq!(meta_obj["original_path"], "evidence.db");
        assert_eq!(meta_obj["dataset"], "messages");
        assert_eq!(meta_obj["row_count"], 1);

        let row: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(row["id"], 7);
        assert_eq!(row["ts"], 1_704_067_200_i64);
        assert_eq!(row["ts_decoded"], "2024-01-01T08:00:00+08:00");
        assert_eq!(row["blob"], "AAECAw==");
        assert_eq!(row["note"], "a,b \"quoted\"\nline");
    }

    #[test]
    fn blob_modes_hex_base64_and_skip() {
        let dir = tempfile::tempdir().unwrap();
        let blob = vec![0x00, 0x01, 0xFF, 0x41];

        let out_hex = dir.path().join("hex.csv");
        export_rows(
            &out_hex,
            ExportFormat::Csv,
            &schema_with_timestamp(),
            &sample_rows(),
            &options(BlobExportMode::Hex),
            &provenance(),
            |_| Ok(blob.clone()),
        )
        .unwrap();
        let hex_text = fs::read_to_string(&out_hex).unwrap();
        assert!(hex_text.contains("1704067200,2024-01-01T08:00:00+08:00,0001ff41,"));

        let out_b64 = dir.path().join("b64.jsonl");
        export_rows(
            &out_b64,
            ExportFormat::JsonLines,
            &schema_with_timestamp(),
            &sample_rows(),
            &options(BlobExportMode::Base64),
            &provenance(),
            |_| Ok(blob.clone()),
        )
        .unwrap();
        let b64_text = fs::read_to_string(&out_b64).unwrap();
        let row: Value = serde_json::from_str(b64_text.lines().nth(1).unwrap()).unwrap();
        assert_eq!(row["blob"], "AAH/QQ==");

        let out_skip = dir.path().join("skip.jsonl");
        export_rows(
            &out_skip,
            ExportFormat::JsonLines,
            &schema_with_timestamp(),
            &sample_rows(),
            &options(BlobExportMode::Skip),
            &provenance(),
            |_| Err(ServiceError::PermissionDenied("must not read".to_string())),
        )
        .unwrap();
        let skip_text = fs::read_to_string(&out_skip).unwrap();
        let row: Value = serde_json::from_str(skip_text.lines().nth(1).unwrap()).unwrap();
        assert!(row["blob"].is_null());

        let out_skip_csv = dir.path().join("skip.csv");
        export_rows(
            &out_skip_csv,
            ExportFormat::Csv,
            &schema_with_timestamp(),
            &sample_rows(),
            &options(BlobExportMode::Skip),
            &provenance(),
            |_| Err(ServiceError::PermissionDenied("must not read".to_string())),
        )
        .unwrap();
        let skip_csv = fs::read_to_string(&out_skip_csv).unwrap();
        assert!(skip_csv.contains("1704067200,2024-01-01T08:00:00+08:00,,"));
    }

    #[test]
    fn limit_and_disabled_decoded_columns_are_honored() {
        let dir = tempfile::tempdir().unwrap();
        let mut rows = sample_rows();
        let mut second = sample_rows().remove(0);
        second.rowid = Some(2);
        second.values[0] = CellValue::Int(8);
        rows.push(second);

        let mut opts = options(BlobExportMode::Skip);
        opts.limit = Some(1);
        opts.include_decoded_timestamps = false;

        let out_csv = dir.path().join("limited.csv");
        let result = export_rows(
            &out_csv,
            ExportFormat::Csv,
            &schema_with_timestamp(),
            &rows,
            &opts,
            &provenance(),
            |_| Err(ServiceError::PermissionDenied("must not read".to_string())),
        )
        .unwrap();
        assert_eq!(result.row_count, 1);
        let csv = fs::read_to_string(&out_csv).unwrap();
        let header = csv.trim_start_matches('\u{FEFF}').lines().next().unwrap();
        assert_eq!(header, "id,ts,blob,note");
        assert!(!csv.contains("ts_decoded"));

        let out_jsonl = dir.path().join("limited.jsonl");
        let result = export_rows(
            &out_jsonl,
            ExportFormat::JsonLines,
            &schema_with_timestamp(),
            &rows,
            &opts,
            &provenance(),
            |_| Err(ServiceError::PermissionDenied("must not read".to_string())),
        )
        .unwrap();
        assert_eq!(result.row_count, 1);
        let text = fs::read_to_string(&out_jsonl).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let row: Value = serde_json::from_str(lines[1]).unwrap();
        assert!(row.get("ts_decoded").is_none());
        assert_eq!(row["id"], 7);
    }
}
