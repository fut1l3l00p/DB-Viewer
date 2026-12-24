//! Read-only parser for Windows Recycle Bin `$I` metadata files.
//!
//! V1 files are a fixed 544-byte structure (version, original size, FILETIME,
//! UTF-16LE path). V2 files store the path character count at offset 24 and the
//! UTF-16LE path immediately after it (`28 + path_chars * 2` bytes).

use std::path::Path;

use chrono::{DateTime, SecondsFormat, Utc};
use futileviewer_service::{
    CellValue, DatasetId, DatasetKind, DatasetSchema, DatasetSummary, FieldSchema, RowData,
    ServiceError, SourceId,
};

const V1_FILE_SIZE: u64 = 544;
const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;
const FILETIME_EPOCH_DIFF_SECS: i64 = 11_644_473_600;

/// Parse a Windows Recycle Bin `$I` metadata file into `(rows, schema, summary)`.
pub fn parse_recycle_bin_i(
    path: &Path,
) -> Result<(Vec<RowData>, DatasetSchema, DatasetSummary), ServiceError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to stat recycle bin $I file {}: {error}",
            path.display()
        ))
    })?;
    if metadata.len() > MAX_METADATA_BYTES {
        return Err(ServiceError::Corrupt(format!(
            "recycle bin $I file is unexpectedly large ({} bytes)",
            metadata.len()
        )));
    }
    let bytes = std::fs::read(path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to read recycle bin $I file {}: {error}",
            path.display()
        ))
    })?;
    if bytes.len() < 24 {
        return Err(ServiceError::Corrupt(format!(
            "recycle bin $I file is shorter than the 24-byte header ({} bytes)",
            bytes.len()
        )));
    }
    let version = read_u64_le(&bytes, 0).unwrap_or(0);
    let original_size = read_u64_le(&bytes, 8).unwrap_or(0);
    let deletion_filetime = read_u64_le(&bytes, 16).unwrap_or(0);

    let version_label = match version {
        1 => "1",
        2 => "2",
        other => {
            return Err(ServiceError::Corrupt(format!(
                "unsupported recycle bin $I version: {other}"
            )));
        }
    };

    let (header_char_count, path_region) = match version {
        1 => {
            if bytes.len() as u64 != V1_FILE_SIZE {
                return Err(ServiceError::Corrupt(format!(
                    "recycle bin $I V1 must be {V1_FILE_SIZE} bytes, got {}",
                    bytes.len()
                )));
            }
            ((V1_FILE_SIZE - 24) / 2, &bytes[24..])
        }
        2 => {
            let chars = read_u32_le(&bytes, 24).ok_or_else(|| {
                ServiceError::Corrupt(
                    "recycle bin $I V2 is missing the path character count".to_string(),
                )
            })? as u64;
            if chars == 0 || chars > 32_768 {
                return Err(ServiceError::Corrupt(format!(
                    "recycle bin $I V2 has invalid path character count: {chars}"
                )));
            }
            let expected = 28u64.saturating_add(chars.saturating_mul(2));
            if bytes.len() as u64 != expected {
                return Err(ServiceError::Corrupt(format!(
                    "recycle bin $I V2 length mismatch: expected {expected} bytes, got {}",
                    bytes.len()
                )));
            }
            (chars, &bytes[28..])
        }
        _ => unreachable!(),
    };

    let (original_path, decoded_units) = decode_utf16le_path(path_region);
    // `path_char_length` is the clean, NUL-trimmed character count of the
    // decoded path. The V2 header count may include the trailing UTF-16 NUL,
    // so it is kept separately in the explanatory note instead of being
    // reported as the path length.
    let path_char_length = decoded_units as u64;
    let path_char_length_note = if version == 2 {
        format!(
            "UTF-16LE 路径实际字符数（去除尾部 NUL 后；V2 头部声明 {header_char_count} 字符，可能包含结尾 NUL）"
        )
    } else {
        "UTF-16LE 路径实际字符数（去除尾部 NUL 后）".to_string()
    };
    let utc_deletion = format_filetime_utc(deletion_filetime);

    let mut rows = Vec::with_capacity(7);
    let mut push_row = |field: &str, value: String, note: &str| {
        let rowid = (rows.len() + 1) as i64;
        rows.push(RowData {
            rowid: Some(rowid),
            values: vec![
                CellValue::Text(field.to_string()),
                CellValue::Text(value),
                CellValue::Text(note.to_string()),
            ],
        });
    };

    push_row(
        "version",
        version_label.to_string(),
        "元数据版本（V1=544 字节固定布局；V2=路径字符数变长布局）",
    );
    push_row(
        "original_size_bytes",
        original_size.to_string(),
        "被删除文件的原始大小（字节）",
    );
    push_row(
        "original_size_human",
        human_size(original_size),
        "被删除文件的原始大小（人类可读）",
    );
    push_row(
        "deletion_time_filetime",
        deletion_filetime.to_string(),
        "Windows FILETIME 原始整数（1601-01-01 起的 100 纳秒数）",
    );
    match utc_deletion {
        Some(ref iso) => push_row("deletion_time_utc", iso.clone(), "UTC ISO-8601 删除时间"),
        None => push_row(
            "deletion_time_utc",
            String::new(),
            "FILETIME 无效或为 0，无法转换为 UTC 时间",
        ),
    }
    push_row(
        "path_char_length",
        path_char_length.to_string(),
        &path_char_length_note,
    );
    push_row(
        "original_path",
        original_path,
        "被删除文件的原始路径（UTF-16LE，首个 NUL 截断）",
    );

    let schema = DatasetSchema {
        source_id: SourceId::new(""),
        dataset_id: DatasetId::new("recycle:meta"),
        fields: vec![text_field("field"), text_field("value"), text_field("note")],
        rowid_column: Some("rowid".to_string()),
        primary_key: Vec::new(),
    };
    let summary = DatasetSummary {
        id: DatasetId::new("recycle:meta"),
        source_id: SourceId::new(""),
        name: "回收站 $I 元数据".to_string(),
        kind: DatasetKind::Table,
        row_count_estimate: Some(rows.len() as u64),
    };
    Ok((rows, schema, summary))
}

fn text_field(name: &str) -> FieldSchema {
    FieldSchema {
        name: name.to_string(),
        declared_type: "TEXT".to_string(),
        storage_affinity: "TEXT".to_string(),
        semantic: None,
        pushdown: false,
    }
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Decode a UTF-16LE path region, stopping at the first NUL unit and trimming
/// any trailing NUL padding. Returns `(decoded_path, clean_char_count)`.
fn decode_utf16le_path(bytes: &[u8]) -> (String, usize) {
    let usable = bytes.len() & !1;
    let mut units = Vec::new();
    let (chunks, _) = bytes[..usable].as_chunks::<2>();
    for chunk in chunks {
        let unit = u16::from_le_bytes(*chunk);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    let len = units.len();
    (String::from_utf16_lossy(&units), len)
}

fn format_filetime_utc(filetime: u64) -> Option<String> {
    if filetime == 0 {
        return None;
    }
    let total_secs = i64::try_from(filetime / 10_000_000).ok()?;
    let unix_secs = total_secs.checked_sub(FILETIME_EPOCH_DIFF_SECS)?;
    let nanos = ((filetime % 10_000_000) * 100) as u32;
    DateTime::<Utc>::from_timestamp(unix_secs, nanos)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut index = 0usize;
    while value >= 1024.0 && index < UNITS.len() - 1 {
        value /= 1024.0;
        index += 1;
    }
    format!("{value:.2} {}", UNITS[index])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "futileviewer_recycle_{tag}_{}_{id}.bin",
            std::process::id()
        ))
    }

    fn encode_path_units(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn row_map(rows: &[RowData]) -> std::collections::BTreeMap<String, String> {
        let mut map = std::collections::BTreeMap::new();
        for row in rows {
            if let (Some(CellValue::Text(field)), Some(CellValue::Text(value))) =
                (row.values.first(), row.values.get(1))
            {
                map.insert(field.clone(), value.clone());
            }
        }
        map
    }

    #[test]
    fn parses_v1_recycle_bin_i() {
        let path = temp_path("v1");
        let mut bytes = vec![0u8; 544];
        bytes[..8].copy_from_slice(&1u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&123_456u64.to_le_bytes());
        // 2023-11-14T22:13:20Z
        bytes[16..24].copy_from_slice(&133_444_736_000_000_000u64.to_le_bytes());
        let encoded = encode_path_units("C:\\Users\\demo\\secret.txt");
        bytes[24..24 + encoded.len()].copy_from_slice(&encoded);
        std::fs::write(&path, &bytes).unwrap();

        let (rows, schema, summary) = parse_recycle_bin_i(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(schema.dataset_id.0, "recycle:meta");
        assert_eq!(
            schema
                .fields
                .iter()
                .map(|field| field.name.as_str())
                .collect::<Vec<_>>(),
            vec!["field", "value", "note"]
        );
        assert_eq!(summary.name, "回收站 $I 元数据");
        assert_eq!(rows.len(), 7);
        let map = row_map(&rows);
        assert_eq!(map.get("version").map(String::as_str), Some("1"));
        assert_eq!(
            map.get("original_size_bytes").map(String::as_str),
            Some("123456")
        );
        assert_eq!(
            map.get("original_size_human").map(String::as_str),
            Some("120.56 KB")
        );
        assert_eq!(
            map.get("deletion_time_filetime").map(String::as_str),
            Some("133444736000000000")
        );
        assert_eq!(
            map.get("deletion_time_utc").map(String::as_str),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(map.get("path_char_length").map(String::as_str), Some("24"));
        assert_eq!(
            map.get("original_path").map(String::as_str),
            Some("C:\\Users\\demo\\secret.txt")
        );
    }

    #[test]
    fn parses_v2_recycle_bin_i() {
        let path = temp_path("v2");
        let original = "C:\\Users\\demo\\文档\\报告.docx";
        let chars = original.encode_utf16().count() as u32;
        let mut bytes = vec![0u8; 28 + chars as usize * 2];
        bytes[..8].copy_from_slice(&2u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&2_097_152u64.to_le_bytes());
        bytes[16..24].copy_from_slice(&133_444_736_000_000_000u64.to_le_bytes());
        bytes[24..28].copy_from_slice(&chars.to_le_bytes());
        let encoded = encode_path_units(original);
        bytes[28..28 + encoded.len()].copy_from_slice(&encoded);
        std::fs::write(&path, &bytes).unwrap();

        let (rows, schema, summary) = parse_recycle_bin_i(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(schema.dataset_id.0, "recycle:meta");
        assert_eq!(summary.kind, DatasetKind::Table);
        let map = row_map(&rows);
        assert_eq!(map.get("version").map(String::as_str), Some("2"));
        assert_eq!(
            map.get("original_size_bytes").map(String::as_str),
            Some("2097152")
        );
        assert_eq!(
            map.get("original_size_human").map(String::as_str),
            Some("2.00 MB")
        );
        assert_eq!(
            map.get("deletion_time_utc").map(String::as_str),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(
            map.get("path_char_length").map(String::as_str),
            Some(chars.to_string().as_str())
        );
        assert_eq!(map.get("original_path").map(String::as_str), Some(original));
    }

    #[test]
    fn a08_v2_nul_inclusive_header_count_reports_clean_path_length() {
        let path = temp_path("v2nul");
        let original = "C:\\Users\\demo\\report.txt";
        let path_units = original.encode_utf16().count() as u32;
        let declared_with_nul = path_units + 1;
        let mut bytes = vec![0u8; 28 + declared_with_nul as usize * 2];
        bytes[..8].copy_from_slice(&2u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&512u64.to_le_bytes());
        bytes[16..24].copy_from_slice(&133_444_736_000_000_000u64.to_le_bytes());
        bytes[24..28].copy_from_slice(&declared_with_nul.to_le_bytes());
        let encoded = encode_path_units(original);
        bytes[28..28 + encoded.len()].copy_from_slice(&encoded);
        // Trailing NUL already zeroed by vec initialization.
        std::fs::write(&path, &bytes).unwrap();

        let (rows, _, _) = parse_recycle_bin_i(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let map = row_map(&rows);
        assert_eq!(
            map.get("path_char_length").map(String::as_str),
            Some(path_units.to_string().as_str())
        );
        assert_eq!(map.get("original_path").map(String::as_str), Some(original));
    }

    #[test]
    fn rejects_corrupt_recycle_bin_i() {
        let path = temp_path("bad");
        std::fs::write(&path, vec![0u8; 32]).unwrap();
        assert!(parse_recycle_bin_i(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
