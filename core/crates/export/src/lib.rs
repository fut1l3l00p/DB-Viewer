//! Export of query result rows to CSV and JSON Lines with provenance metadata.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use chrono::{FixedOffset, SecondsFormat, TimeZone, Utc};
use futileviewer_service::{
    BlobExportMode, BlobRefId, CellValue, DatasetSchema, ExportFormat, ExportOptions, ExportResult,
    FieldSchema, RowData, ServiceError, SortSpec, ViewMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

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
    // Neutralize spreadsheet formula injection by prefixing a single quote when
    // the cell starts with a formula-triggering character, matching timeline CSV export.
    let neutralized = match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{value}"),
        _ => value.to_string(),
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(neutralized.len() + 2);
        out.push('"');
        for ch in neutralized.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        neutralized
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
        "unix_s" | "unix" | "unix_sec" | "unix_seconds" | "unixsec" => Some(EpochKind::UnixSec),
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
    let single_page = std::iter::once(Ok(rows.to_vec()));
    export_rows_streaming(
        output_path,
        format,
        schema,
        single_page,
        options,
        provenance,
        read_blob,
    )
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Stream-export paged rows directly to a temporary file and atomically replace `output_path`
/// without materializing the entire dataset or output buffer in memory.
pub fn export_rows_streaming<I, F>(
    output_path: &Path,
    format: ExportFormat,
    schema: &DatasetSchema,
    pages: I,
    options: &ExportOptions,
    provenance: &ExportProvenance,
    read_blob: F,
) -> Result<ExportResult, ServiceError>
where
    I: IntoIterator<Item = Result<Vec<RowData>, ServiceError>>,
    F: Fn(&BlobRefId) -> Result<Vec<u8>, ServiceError>,
{
    use std::io::{BufWriter, Write as _};

    let row_limit = options
        .limit
        .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX))
        .unwrap_or(usize::MAX);
    let tmp_path = temp_export_path(output_path);
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let mut row_count: u64 = 0;
    let mut bytes_written: u64 = 0;

    (|| -> Result<(), ServiceError> {
        let file = fs::File::create(&tmp_path).map_err(|err| {
            ServiceError::Io(format!(
                "failed to create temporary export file {}: {err}",
                tmp_path.display()
            ))
        })?;
        let mut writer = BufWriter::new(file);

        match format {
            ExportFormat::Csv => {
                let bom = "\u{FEFF}";
                writer.write_all(bom.as_bytes())?;
                bytes_written += bom.len() as u64;

                let mut header: Vec<String> = Vec::new();
                for field in &schema.fields {
                    header.push(csv_escape(&field.name));
                    if is_timestamp_field(field) && options.include_decoded_timestamps {
                        header.push(csv_escape(&format!("{}_decoded", field.name)));
                    }
                }
                let header_line = format!("{}\n", header.join(","));
                writer.write_all(header_line.as_bytes())?;
                bytes_written += header_line.len() as u64;

                'outer_csv: for page_res in pages {
                    let page_rows = page_res?;
                    for row in page_rows {
                        if (row_count as usize) >= row_limit {
                            break 'outer_csv;
                        }
                        let mut cells = Vec::with_capacity(header.len());
                        for (idx, field) in schema.fields.iter().enumerate() {
                            let value = row.values.get(idx);
                            let raw = render_csv_raw(value, &options.blob_mode, &read_blob)?;
                            cells.push(csv_escape(&raw));
                            if is_timestamp_field(field) && options.include_decoded_timestamps {
                                let decoded =
                                    decode_timestamp(value, field, provenance.tz_offset_secs)
                                        .unwrap_or_default();
                                cells.push(csv_escape(&decoded));
                            }
                        }
                        let line = format!("{}\n", cells.join(","));
                        writer.write_all(line.as_bytes())?;
                        bytes_written += line.len() as u64;
                        row_count += 1;
                    }
                }
            }
            ExportFormat::JsonLines => {
                // Stream data rows to a sibling body temp file first so we know the exact
                // exported row_count without running a separate pre-scan COUNT(*), then
                // assemble the final temp file with the accurate `_meta` header line in O(1) RAM.
                drop(writer);
                let body_tmp_path = temp_export_path(output_path);
                // Declared BEFORE any file handle so Rust drops all handles BEFORE deleting body_tmp_path.
                let _body_guard = TempFileGuard::new(body_tmp_path.clone());
                {
                    let body_file = fs::File::create(&body_tmp_path).map_err(|err| {
                        ServiceError::Io(format!(
                            "failed to create temporary export body file {}: {err}",
                            body_tmp_path.display()
                        ))
                    })?;
                    let mut body_writer = BufWriter::new(body_file);
                    'outer_jsonl: for page_res in pages {
                        let page_rows = page_res?;
                        for row in page_rows {
                            if (row_count as usize) >= row_limit {
                                break 'outer_jsonl;
                            }
                            let mut object = Map::new();
                            for (idx, field) in schema.fields.iter().enumerate() {
                                let value = row.values.get(idx);
                                let raw = render_json_raw(value, &options.blob_mode, &read_blob)?;
                                object.insert(field.name.clone(), raw);
                                if is_timestamp_field(field) && options.include_decoded_timestamps {
                                    let decoded =
                                        decode_timestamp(value, field, provenance.tz_offset_secs);
                                    let decoded_value = match decoded {
                                        Some(text) => Value::String(text),
                                        None => Value::Null,
                                    };
                                    object.insert(format!("{}_decoded", field.name), decoded_value);
                                }
                            }
                            let line =
                                format!("{}\n", serde_json::to_string(&Value::Object(object))?);
                            body_writer.write_all(line.as_bytes())?;
                            row_count += 1;
                        }
                    }
                    body_writer.flush()?;
                }

                {
                    let final_file = fs::File::create(&tmp_path).map_err(|err| {
                        ServiceError::Io(format!(
                            "failed to reopen temporary export file {}: {err}",
                            tmp_path.display()
                        ))
                    })?;
                    let mut final_writer = BufWriter::new(final_file);
                    let mut final_prov = provenance.clone();
                    final_prov.row_count = row_count;
                    let meta = serde_json::json!({ "_meta": final_prov });
                    let meta_line = format!("{}\n", serde_json::to_string(&meta)?);
                    final_writer.write_all(meta_line.as_bytes())?;
                    bytes_written += meta_line.len() as u64;

                    let mut body_reader = fs::File::open(&body_tmp_path).map_err(|err| {
                        ServiceError::Io(format!(
                            "failed to open temporary export body file {}: {err}",
                            body_tmp_path.display()
                        ))
                    })?;
                    let copied =
                        std::io::copy(&mut body_reader, &mut final_writer).map_err(|err| {
                            ServiceError::Io(format!("failed to copy jsonl body: {err}"))
                        })?;
                    bytes_written += copied;
                    final_writer.flush()?;
                    let _ = final_writer.get_ref().sync_all();
                }
                return Ok(());
            }
        }
        writer.flush()?;
        let _ = writer.get_ref().sync_all();
        Ok(())
    })()?;

    atomic_replace_file(&tmp_path, output_path)?;
    tmp_guard.disarm();

    let output_sha256 = compute_file_sha256(output_path)?;

    let meta_out = if matches!(format, ExportFormat::Csv) {
        let mut meta_os = output_path.as_os_str().to_os_string();
        meta_os.push(".meta.json");
        let meta_path = PathBuf::from(meta_os);
        let mut final_prov = provenance.clone();
        final_prov.row_count = row_count;
        let mut meta_bytes = serde_json::to_vec_pretty(&final_prov)?;
        meta_bytes.push(b'\n');
        atomic_write_bytes(&meta_path, &meta_bytes)?;
        Some(meta_path.to_string_lossy().to_string())
    } else {
        None
    };

    Ok(ExportResult {
        path: output_path.to_string_lossy().to_string(),
        format,
        row_count,
        bytes_written,
        sha256: Some(output_sha256),
        meta_path: meta_out,
    })
}

pub fn compute_file_sha256(path: &Path) -> Result<String, ServiceError> {
    use std::io::Read as _;
    let mut file = fs::File::open(path).map_err(|err| {
        ServiceError::Io(format!(
            "failed to open exported file for SHA-256 {}: {err}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            ServiceError::Io(format!(
                "failed to read exported file for SHA-256 {}: {err}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

fn temp_export_path(target: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".{file_name}.futileviewer-tmp-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), ServiceError> {
    let tmp_path = temp_export_path(target);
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
    atomic_replace_file(&tmp_path, target)
}

#[cfg(windows)]
fn atomic_replace_file(tmp_path: &Path, target: &Path) -> Result<(), ServiceError> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    let src: Vec<u16> = tmp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: both pointers are valid NUL-terminated UTF-16 buffers for the call duration.
    let ok = unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(tmp_path);
        return Err(ServiceError::Io(format!(
            "failed to atomically replace export file {}: {err}",
            target.display()
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace_file(tmp_path: &Path, target: &Path) -> Result<(), ServiceError> {
    if let Err(err) = fs::rename(tmp_path, target) {
        let _ = fs::remove_file(tmp_path);
        return Err(ServiceError::Io(format!(
            "failed to finalize export file {}: {err}",
            target.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futileviewer_service::{
        BlobExportMode, CellValue, DatasetId, ExportFormat, ExportOptions, FieldSchema,
        FieldSemantic, RowData, SortDir, SortSpec, SourceId, ViewMode,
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
        assert_eq!(
            result.sha256.as_deref(),
            Some(bytes_to_hex(&Sha256::digest(&raw)).as_str())
        );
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
    fn csv_escape_neutralizes_formula_injection_prefixes() {
        assert_eq!(csv_escape("=1+1"), "'=1+1");
        assert_eq!(csv_escape("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");
        assert_eq!(csv_escape("-42"), "'-42");
        assert_eq!(csv_escape("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(csv_escape("\tformula"), "'\tformula");
        assert_eq!(csv_escape("\rformula"), "\"'\rformula\"");
        assert_eq!(csv_escape("plain text"), "plain text");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("=cmd,\"x\""), "\"'=cmd,\"\"x\"\"\"");

        // End-to-end CSV row: text cell starting with '=' must be neutralized.
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("formula.csv");
        let mut schema = schema_with_timestamp();
        schema.fields.truncate(1);
        let rows = vec![RowData {
            rowid: Some(1),
            values: vec![CellValue::Text("=HYPERLINK(\"http://evil\")".to_string())],
        }];
        let opts = options(BlobExportMode::Skip);
        export_rows(
            &out,
            ExportFormat::Csv,
            &schema,
            &rows,
            &opts,
            &provenance(),
            |_| Err(ServiceError::PermissionDenied("skip".to_string())),
        )
        .unwrap();
        let text = fs::read_to_string(&out).unwrap();
        assert!(
            text.contains("\"'=HYPERLINK(\"\"http://evil\"\")\""),
            "formula cell must be prefixed with a single quote: {text}"
        );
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

    #[test]
    fn v2_06_jsonl_streaming_meta_row_count_matches_actual_rows_without_prescan() {
        let dir = tempfile::tempdir().unwrap();
        let out_jsonl = dir.path().join("streaming.jsonl");
        let mut prov = provenance();
        // Caller intentionally passes row_count=0 (no pre-scan COUNT).
        prov.row_count = 0;

        let base = sample_rows();
        let pages = vec![Ok(base.clone()), Ok(vec![base[0].clone(), base[0].clone()])];
        let opts = options(BlobExportMode::Skip);
        let result = export_rows_streaming(
            &out_jsonl,
            ExportFormat::JsonLines,
            &schema_with_timestamp(),
            pages,
            &opts,
            &prov,
            |_| Err(ServiceError::PermissionDenied("skip".to_string())),
        )
        .unwrap();
        assert_eq!(result.row_count, 3);
        let text = fs::read_to_string(&out_jsonl).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        let meta_line: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(meta_line["_meta"]["row_count"], 3);
    }

    #[test]
    fn v3_04_jsonl_error_paths_leave_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let out_jsonl = dir.path().join("failed.jsonl");
        let base = sample_rows();

        // 1. Page iterator error mid-stream must leave zero `.futileviewer-tmp-*` files.
        let pages = vec![
            Ok(base.clone()),
            Err(ServiceError::Io("injected page read failure".to_string())),
        ];
        let err = export_rows_streaming(
            &out_jsonl,
            ExportFormat::JsonLines,
            &schema_with_timestamp(),
            pages,
            &options(BlobExportMode::Skip),
            &provenance(),
            |_| Ok(Vec::new()),
        )
        .unwrap_err();
        assert!(matches!(err, ServiceError::Io(_)));
        assert!(!out_jsonl.exists());
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("futileviewer-tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files leaked on page error: {leftovers:?}"
        );

        // 2. Oversized BLOB callback error must also leave zero `.futileviewer-tmp-*` files.
        let err2 = export_rows_streaming(
            &out_jsonl,
            ExportFormat::JsonLines,
            &schema_with_timestamp(),
            vec![Ok(base)],
            &options(BlobExportMode::Hex),
            &provenance(),
            |_| {
                Err(ServiceError::InvalidArgument(
                    "blob exceeds 16 MiB export limit".to_string(),
                ))
            },
        )
        .unwrap_err();
        assert!(matches!(err2, ServiceError::InvalidArgument(_)));
        let leftovers2: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("futileviewer-tmp"))
            .collect();
        assert!(
            leftovers2.is_empty(),
            "temp files leaked on blob error: {leftovers2:?}"
        );
    }
}
