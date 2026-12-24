//! Pure-Rust read-only Tencent MMKV append-only key-value parser.
//!
//! Layout: 4-byte LE `actual_size` followed by a stream of
//! `varint(key_len) + key_bytes + varint(val_len) + val_bytes` records.
//! Preserves both current live values and overwritten historical entries
//! with exact byte offsets for forensic analysis.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use futileviewer_model::{FormatParser, ParserCapabilities};
use futileviewer_service::{
    CellValue, DatasetId, DatasetKind, DatasetSchema, DatasetSummary, FieldSchema, RowData,
    ServiceError, SourceId,
};

pub struct MmkvParser;

impl FormatParser for MmkvParser {
    fn format_id(&self) -> &'static str {
        "mmkv"
    }

    fn capabilities(&self) -> ParserCapabilities {
        ParserCapabilities {
            supports_tables: true,
            supports_tree: false,
            supports_kv: true,
            supports_sql_query: false,
            supports_page_access: true,
            supports_deleted_recovery: true,
            supports_wal: false,
            supports_encryption: true,
            supports_timestamp_hints: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MmkvRecord {
    pub key: String,
    pub value: Vec<u8>,
    pub raw_offset: u64,
    pub is_historical: bool,
}

fn read_varint32(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift <= 35 {
        let b = buf[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return usize::try_from(result).ok();
        }
        shift += 7;
    }
    None
}

const MAX_MMKV_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub fn parse_mmkv_file(path: &Path) -> Result<Vec<MmkvRecord>, ServiceError> {
    let mut file =
        File::open(path).map_err(|e| ServiceError::Io(format!("failed to open MMKV file: {e}")))?;
    let len = file
        .metadata()
        .map_err(|e| ServiceError::Io(format!("failed to stat MMKV file: {e}")))?
        .len();
    if len > MAX_MMKV_FILE_BYTES {
        return Err(ServiceError::InvalidArgument(format!(
            "MMKV 文件大小 ({len} B) 超过 {} MiB 解析上限，请使用 Hex 视图查看",
            MAX_MMKV_FILE_BYTES / (1024 * 1024)
        )));
    }
    let mut data = Vec::with_capacity(len as usize);
    file.read_to_end(&mut data)
        .map_err(|e| ServiceError::Io(format!("failed to read MMKV file: {e}")))?;
    parse_mmkv_bytes(&data)
}

/// Extract the 16-byte AES-CFB IV from a companion MMKV `.crc` file (bytes 12..28).
pub fn read_mmkv_crc_iv(crc_path: &Path) -> Result<[u8; 16], ServiceError> {
    let mut file = File::open(crc_path)
        .map_err(|e| ServiceError::Io(format!("failed to open MMKV .crc file: {e}")))?;
    let mut header = [0u8; 28];
    file.read_exact(&mut header)
        .map_err(|e| ServiceError::Corrupt(format!("MMKV .crc file too short for IV: {e}")))?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&header[12..28]);
    Ok(iv)
}

/// Decrypt an AES-128-CFB-128 payload in place using MMKV's key padding rules
/// (first 16 bytes of `crypt_key`, right-padded with zeros if shorter).
pub fn decrypt_mmkv_aes_cfb128(ciphertext: &[u8], crypt_key: &[u8], iv: [u8; 16]) -> Vec<u8> {
    let mut key_bytes = [0u8; 16];
    let n = crypt_key.len().min(16);
    key_bytes[..n].copy_from_slice(&crypt_key[..n]);
    let cipher = Aes128::new(&key_bytes.into());

    let mut out = Vec::with_capacity(ciphertext.len());
    let mut feedback = iv;
    for chunk in ciphertext.chunks(16) {
        let mut keystream = feedback.into();
        cipher.encrypt_block(&mut keystream);
        for (i, &ct_byte) in chunk.iter().enumerate() {
            out.push(ct_byte ^ keystream[i]);
        }
        if chunk.len() == 16 {
            feedback.copy_from_slice(chunk);
        }
    }
    out
}

/// Decrypt and parse an AES-128-CFB encrypted MMKV file buffer.
///
/// MMKV stores the 4-byte LE `actual_size` header in plaintext and encrypts
/// the payload starting at byte offset 4.
pub fn parse_mmkv_encrypted_bytes(
    data: &[u8],
    crypt_key: &[u8],
    iv: [u8; 16],
) -> Result<Vec<MmkvRecord>, ServiceError> {
    if data.len() < 4 {
        return Err(ServiceError::Corrupt(
            "file too small to contain MMKV 4-byte header".to_string(),
        ));
    }
    let declared_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let payload_end = if declared_len == 0 {
        data.len()
    } else {
        (4usize.saturating_add(declared_len)).min(data.len())
    };
    let decrypted_payload = decrypt_mmkv_aes_cfb128(&data[4..payload_end], crypt_key, iv);
    let mut reconstructed = Vec::with_capacity(4 + decrypted_payload.len());
    reconstructed.extend_from_slice(&(decrypted_payload.len() as u32).to_le_bytes());
    reconstructed.extend_from_slice(&decrypted_payload);
    parse_mmkv_bytes(&reconstructed)
}

/// Decrypt and parse an AES-128-CFB encrypted MMKV file on disk.
///
/// If `iv_override` is `None`, reads the 16-byte IV from `<path>.crc`.
pub fn parse_mmkv_encrypted_file(
    path: &Path,
    crypt_key: &[u8],
    iv_override: Option<[u8; 16]>,
) -> Result<Vec<MmkvRecord>, ServiceError> {
    let iv = match iv_override {
        Some(v) => v,
        None => {
            let mut crc_os = path.as_os_str().to_os_string();
            crc_os.push(".crc");
            read_mmkv_crc_iv(Path::new(&crc_os))?
        }
    };
    let mut file =
        File::open(path).map_err(|e| ServiceError::Io(format!("failed to open MMKV file: {e}")))?;
    let len = file
        .metadata()
        .map_err(|e| ServiceError::Io(format!("failed to stat MMKV file: {e}")))?
        .len();
    if len > MAX_MMKV_FILE_BYTES {
        return Err(ServiceError::InvalidArgument(format!(
            "MMKV 文件大小 ({len} B) 超过 {} MiB 解析上限，请使用 Hex 视图查看",
            MAX_MMKV_FILE_BYTES / (1024 * 1024)
        )));
    }
    let mut data = Vec::with_capacity(len as usize);
    file.read_to_end(&mut data)
        .map_err(|e| ServiceError::Io(format!("failed to read MMKV file: {e}")))?;
    parse_mmkv_encrypted_bytes(&data, crypt_key, iv)
}

pub fn parse_mmkv_bytes(data: &[u8]) -> Result<Vec<MmkvRecord>, ServiceError> {
    if data.len() < 4 {
        return Err(ServiceError::Corrupt(
            "file too small to contain MMKV 4-byte header".to_string(),
        ));
    }
    let declared_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let has_sentinel = data.len() >= 8 && data[4..8] == [0xff, 0xff, 0xff, 0x07];
    let mut pos = if has_sentinel { 8usize } else { 4usize };
    let payload_end = if declared_len == 0 {
        data.len()
    } else {
        (4usize.saturating_add(declared_len)).min(data.len())
    };
    let mut records: Vec<MmkvRecord> = Vec::new();
    let mut last_idx_by_key: HashMap<String, usize> = HashMap::new();

    while pos < payload_end {
        if data[pos] == 0 {
            break;
        }
        let rec_offset = pos as u64;
        let Some(key_len) = read_varint32(data, &mut pos) else {
            break;
        };
        if key_len == 0 || pos + key_len > payload_end {
            break;
        }
        let key = String::from_utf8_lossy(&data[pos..pos + key_len]).into_owned();
        pos += key_len;

        let Some(val_len) = read_varint32(data, &mut pos) else {
            break;
        };
        if pos + val_len > payload_end {
            break;
        }
        let value = data[pos..pos + val_len].to_vec();
        pos += val_len;

        if let Some(prev_idx) = last_idx_by_key.insert(key.clone(), records.len()) {
            records[prev_idx].is_historical = true;
        }
        records.push(MmkvRecord {
            key,
            value,
            raw_offset: rec_offset,
            is_historical: false,
        });
    }
    Ok(records)
}

fn format_mmkv_value(val: &[u8]) -> String {
    if val.is_empty() {
        return "<empty/deleted>".to_string();
    }
    // Check if value is a protobuf length-delimited UTF-8 string (common in MMKV)
    let mut p = 0usize;
    if let Some(str_len) = read_varint32(val, &mut p) {
        if p + str_len == val.len() && str_len > 0 {
            if let Ok(s) = std::str::from_utf8(&val[p..]) {
                if !s
                    .bytes()
                    .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
                {
                    return s.to_string();
                }
            }
        }
    }
    if let Ok(s) = std::str::from_utf8(val) {
        if !s
            .bytes()
            .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
        {
            return s.to_string();
        }
    }
    let preview = val.len().min(64);
    let mut hex = String::with_capacity(preview * 2 + 12);
    hex.push_str("0x");
    for &b in &val[..preview] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn records_to_rows(records: &[MmkvRecord]) -> Vec<RowData> {
    records
        .iter()
        .enumerate()
        .map(|(idx, r)| RowData {
            rowid: Some((idx + 1) as i64),
            values: vec![
                CellValue::Text(
                    if r.is_historical {
                        "Historical"
                    } else {
                        "Live"
                    }
                    .to_string(),
                ),
                CellValue::Text(r.key.clone()),
                CellValue::Text(format_mmkv_value(&r.value)),
                CellValue::Int(r.value.len() as i64),
                CellValue::Int(r.raw_offset as i64),
            ],
        })
        .collect()
}

pub fn mmkv_dataset_summary(source_id: &SourceId, row_count: u64) -> DatasetSummary {
    DatasetSummary {
        id: DatasetId::new("mmkv:entries"),
        source_id: source_id.clone(),
        name: "MMKV 键值记录（含历史覆盖）".to_string(),
        kind: DatasetKind::Table,
        row_count_estimate: Some(row_count),
    }
}

pub fn mmkv_dataset_schema(source_id: &SourceId) -> DatasetSchema {
    DatasetSchema {
        source_id: source_id.clone(),
        dataset_id: DatasetId::new("mmkv:entries"),
        fields: vec![
            FieldSchema {
                name: "status".to_string(),
                declared_type: "TEXT".to_string(),
                storage_affinity: "TEXT".to_string(),
                semantic: None,
                pushdown: false,
            },
            FieldSchema {
                name: "key".to_string(),
                declared_type: "TEXT".to_string(),
                storage_affinity: "TEXT".to_string(),
                semantic: None,
                pushdown: false,
            },
            FieldSchema {
                name: "value".to_string(),
                declared_type: "TEXT".to_string(),
                storage_affinity: "TEXT".to_string(),
                semantic: None,
                pushdown: false,
            },
            FieldSchema {
                name: "value_bytes".to_string(),
                declared_type: "INTEGER".to_string(),
                storage_affinity: "INTEGER".to_string(),
                semantic: None,
                pushdown: false,
            },
            FieldSchema {
                name: "raw_offset".to_string(),
                declared_type: "INTEGER".to_string(),
                storage_affinity: "INTEGER".to_string(),
                semantic: None,
                pushdown: false,
            },
        ],
        rowid_column: Some("rowid".to_string()),
        primary_key: vec!["key".to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_varint(out: &mut Vec<u8>, mut v: usize) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    #[test]
    fn parses_mmkv_append_log_and_marks_overwritten_history() {
        let mut payload = Vec::new();
        for (k, v) in [("token", "old_val"), ("token", "new_val"), ("uid", "42")] {
            push_varint(&mut payload, k.len());
            payload.extend_from_slice(k.as_bytes());
            push_varint(&mut payload, v.len());
            payload.extend_from_slice(v.as_bytes());
        }
        let mut buf = (payload.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&payload);

        let recs = parse_mmkv_bytes(&buf).unwrap();
        assert_eq!(recs.len(), 3);
        assert!(recs[0].is_historical);
        assert_eq!(recs[0].value, b"old_val");
        assert!(!recs[1].is_historical);
        assert_eq!(recs[1].value, b"new_val");
        assert!(!recs[2].is_historical);
    }

    fn encrypt_mmkv_aes_cfb128(plaintext: &[u8], crypt_key: &[u8], iv: [u8; 16]) -> Vec<u8> {
        let mut key_bytes = [0u8; 16];
        let n = crypt_key.len().min(16);
        key_bytes[..n].copy_from_slice(&crypt_key[..n]);
        let cipher = Aes128::new(&key_bytes.into());
        let mut out = Vec::with_capacity(plaintext.len());
        let mut feedback = iv;
        for chunk in plaintext.chunks(16) {
            let mut keystream = feedback.into();
            cipher.encrypt_block(&mut keystream);
            let mut ct_block = [0u8; 16];
            for (i, &pt_byte) in chunk.iter().enumerate() {
                let c = pt_byte ^ keystream[i];
                out.push(c);
                ct_block[i] = c;
            }
            if chunk.len() == 16 {
                feedback = ct_block;
            }
        }
        out
    }

    #[test]
    fn decrypts_aes_cfb128_mmkv_payload_and_parses_records() {
        let mut payload = vec![0xff, 0xff, 0xff, 0x07];
        for (k, v) in [("session_key", "secret_abc_123456"), ("env", "prod")] {
            push_varint(&mut payload, k.len());
            payload.extend_from_slice(k.as_bytes());
            push_varint(&mut payload, v.len());
            payload.extend_from_slice(v.as_bytes());
        }
        let key = b"my_mmkv_key";
        let iv = [0x11u8; 16];
        let ct = encrypt_mmkv_aes_cfb128(&payload, key, iv);
        let mut file_buf = (ct.len() as u32).to_le_bytes().to_vec();
        file_buf.extend_from_slice(&ct);

        let recs = parse_mmkv_encrypted_bytes(&file_buf, key, iv).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].key, "session_key");
        assert_eq!(recs[0].value, b"secret_abc_123456");
        assert_eq!(recs[1].key, "env");
        assert_eq!(recs[1].value, b"prod");
    }
}
