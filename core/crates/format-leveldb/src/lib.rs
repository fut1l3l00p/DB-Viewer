//! Pure-Rust read-only LevelDB SSTable (`.ldb` / `.sst`) parser.
//!
//! Decodes the 48-byte footer, index block, uncompressed or Snappy-compressed
//! data blocks, prefix-compressed keys, and internal key sequence/tombstone tags.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use futileviewer_model::{FormatParser, ParserCapabilities};
use futileviewer_service::{
    CellValue, DatasetId, DatasetKind, DatasetSchema, DatasetSummary, FieldSchema, RowData,
    ServiceError, SourceId,
};

const LEVELDB_MAGIC: [u8; 8] = [0x57, 0xfb, 0x80, 0x8b, 0x24, 0x75, 0x47, 0xdb];
const FOOTER_LEN: usize = 48;
const BLOCK_TRAILER_LEN: usize = 5;

pub struct LevelDbParser;

impl FormatParser for LevelDbParser {
    fn format_id(&self) -> &'static str {
        "leveldb"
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
            supports_encryption: false,
            supports_timestamp_hints: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LevelDbEntry {
    pub seq: u64,
    pub deleted: bool,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub raw_offset: u64,
}

fn read_varint64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift <= 63 {
        let b = buf[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_block(data: &[u8], offset: u64, size: u64) -> Result<Vec<u8>, ServiceError> {
    let start = usize::try_from(offset)
        .map_err(|_| ServiceError::Corrupt("leveldb block offset overflow".to_string()))?;
    let len = usize::try_from(size)
        .map_err(|_| ServiceError::Corrupt("leveldb block size overflow".to_string()))?;
    let end = start
        .checked_add(len)
        .and_then(|e| e.checked_add(BLOCK_TRAILER_LEN))
        .ok_or_else(|| ServiceError::Corrupt("leveldb block bounds overflow".to_string()))?;
    if end > data.len() {
        return Err(ServiceError::Corrupt(
            "leveldb block extends past end of file".to_string(),
        ));
    }
    let raw = &data[start..start + len];
    let comp_type = data[start + len];
    match comp_type {
        0 => Ok(raw.to_vec()),
        1 => snap::raw::Decoder::new()
            .decompress_vec(raw)
            .map_err(|e| ServiceError::Corrupt(format!("leveldb snappy decompress failed: {e}"))),
        other => Err(ServiceError::Unsupported(format!(
            "unsupported leveldb block compression type: {other}"
        ))),
    }
}

type KvPair = (Vec<u8>, Vec<u8>);

fn decode_block_entries(block: &[u8]) -> Result<Vec<KvPair>, ServiceError> {
    if block.len() < 4 {
        return Ok(Vec::new());
    }
    let num_restarts = u32::from_le_bytes([
        block[block.len() - 4],
        block[block.len() - 3],
        block[block.len() - 2],
        block[block.len() - 1],
    ]) as usize;
    let restarts_bytes = num_restarts.saturating_mul(4).saturating_add(4);
    if restarts_bytes > block.len() {
        return Err(ServiceError::Corrupt(
            "leveldb block restart array exceeds block length".to_string(),
        ));
    }
    let limit = block.len() - restarts_bytes;
    let mut pos = 0usize;
    let mut last_key: Vec<u8> = Vec::new();
    let mut out = Vec::new();
    while pos < limit {
        let Some(shared) = read_varint64(block, &mut pos).map(|v| v as usize) else {
            break;
        };
        let Some(non_shared) = read_varint64(block, &mut pos).map(|v| v as usize) else {
            break;
        };
        let Some(val_len) = read_varint64(block, &mut pos).map(|v| v as usize) else {
            break;
        };
        if shared > last_key.len() || pos + non_shared + val_len > limit {
            break;
        }
        let mut key = Vec::with_capacity(shared + non_shared);
        key.extend_from_slice(&last_key[..shared]);
        key.extend_from_slice(&block[pos..pos + non_shared]);
        pos += non_shared;
        let value = block[pos..pos + val_len].to_vec();
        pos += val_len;
        last_key = key.clone();
        out.push((key, value));
    }
    Ok(out)
}

const MAX_LEVELDB_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Parse a LevelDB SSTable file (`.ldb` / `.sst`) into entries.
pub fn parse_sstable_file(path: &Path) -> Result<Vec<LevelDbEntry>, ServiceError> {
    let mut file = File::open(path)
        .map_err(|e| ServiceError::Io(format!("failed to open leveldb file: {e}")))?;
    let len = file
        .metadata()
        .map_err(|e| ServiceError::Io(format!("failed to stat leveldb file: {e}")))?
        .len();
    if len > MAX_LEVELDB_FILE_BYTES {
        return Err(ServiceError::InvalidArgument(format!(
            "LevelDB SSTable 文件大小 ({len} B) 超过 {} MiB 解析上限，请使用 Hex 视图查看",
            MAX_LEVELDB_FILE_BYTES / (1024 * 1024)
        )));
    }
    let mut data = Vec::with_capacity(len as usize);
    file.read_to_end(&mut data)
        .map_err(|e| ServiceError::Io(format!("failed to read leveldb file: {e}")))?;
    parse_sstable_bytes(&data)
}

pub fn parse_sstable_bytes(data: &[u8]) -> Result<Vec<LevelDbEntry>, ServiceError> {
    if data.len() < FOOTER_LEN {
        return Err(ServiceError::Corrupt(
            "file too small to be a LevelDB SSTable".to_string(),
        ));
    }
    let footer = &data[data.len() - FOOTER_LEN..];
    if footer[FOOTER_LEN - 8..] != LEVELDB_MAGIC {
        return Err(ServiceError::Corrupt(
            "invalid LevelDB SSTable magic".to_string(),
        ));
    }
    let mut pos = 0usize;
    let _meta_off = read_varint64(footer, &mut pos)
        .ok_or_else(|| ServiceError::Corrupt("invalid metaindex offset".to_string()))?;
    let _meta_size = read_varint64(footer, &mut pos)
        .ok_or_else(|| ServiceError::Corrupt("invalid metaindex size".to_string()))?;
    let index_off = read_varint64(footer, &mut pos)
        .ok_or_else(|| ServiceError::Corrupt("invalid index offset".to_string()))?;
    let index_size = read_varint64(footer, &mut pos)
        .ok_or_else(|| ServiceError::Corrupt("invalid index size".to_string()))?;

    let index_block = read_block(data, index_off, index_size)?;
    let index_entries = decode_block_entries(&index_block)?;

    let mut entries = Vec::new();
    for (_sep_key, handle_bytes) in index_entries {
        let mut hp = 0usize;
        let Some(blk_off) = read_varint64(&handle_bytes, &mut hp) else {
            continue;
        };
        let Some(blk_size) = read_varint64(&handle_bytes, &mut hp) else {
            continue;
        };
        let data_block = read_block(data, blk_off, blk_size)?;
        let kv_pairs = decode_block_entries(&data_block)?;
        for (raw_key, value) in kv_pairs {
            let (user_key, seq, deleted) = if raw_key.len() >= 8 {
                let tag = u64::from_le_bytes(raw_key[raw_key.len() - 8..].try_into().unwrap());
                let val_type = (tag & 0xff) as u8;
                let seq = tag >> 8;
                if val_type <= 1 {
                    (raw_key[..raw_key.len() - 8].to_vec(), seq, val_type == 0)
                } else {
                    (raw_key, 0, false)
                }
            } else {
                (raw_key, 0, false)
            };
            entries.push(LevelDbEntry {
                seq,
                deleted,
                key: user_key,
                value,
                raw_offset: blk_off,
            });
        }
    }
    Ok(entries)
}

fn bytes_to_display(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if !s
            .bytes()
            .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
        {
            return s.to_string();
        }
    }
    let preview = bytes.len().min(64);
    let mut hex = String::with_capacity(preview * 2 + 16);
    hex.push_str("0x");
    for &b in &bytes[..preview] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    if bytes.len() > preview {
        hex.push_str(&format!(" ... ({} B)", bytes.len()));
    }
    hex
}

pub fn entries_to_rows(entries: &[LevelDbEntry]) -> Vec<RowData> {
    entries
        .iter()
        .enumerate()
        .map(|(idx, e)| RowData {
            rowid: Some((idx + 1) as i64),
            values: vec![
                CellValue::Int(e.seq as i64),
                CellValue::Text(if e.deleted { "Deleted" } else { "Live" }.to_string()),
                CellValue::Text(bytes_to_display(&e.key)),
                CellValue::Text(bytes_to_display(&e.value)),
                CellValue::Int(e.raw_offset as i64),
            ],
        })
        .collect()
}

pub fn leveldb_dataset_summary(source_id: &SourceId, row_count: u64) -> DatasetSummary {
    DatasetSummary {
        id: DatasetId::new("leveldb:entries"),
        source_id: source_id.clone(),
        name: "LevelDB 键值表".to_string(),
        kind: DatasetKind::Table,
        row_count_estimate: Some(row_count),
    }
}

pub fn leveldb_dataset_schema(source_id: &SourceId) -> DatasetSchema {
    DatasetSchema {
        source_id: source_id.clone(),
        dataset_id: DatasetId::new("leveldb:entries"),
        fields: vec![
            FieldSchema {
                name: "seq".to_string(),
                declared_type: "INTEGER".to_string(),
                storage_affinity: "INTEGER".to_string(),
                semantic: None,
                pushdown: false,
            },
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
                name: "block_offset".to_string(),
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

    fn write_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn build_uncompressed_block(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut blk = Vec::new();
        for (k, v) in entries {
            write_varint(&mut blk, 0);
            write_varint(&mut blk, k.len() as u64);
            write_varint(&mut blk, v.len() as u64);
            blk.extend_from_slice(k);
            blk.extend_from_slice(v);
        }
        blk.extend_from_slice(&0u32.to_le_bytes()); // restart[0] = 0
        blk.extend_from_slice(&1u32.to_le_bytes()); // num_restarts = 1
        blk
    }

    #[test]
    fn parses_synthetic_sstable_with_live_and_deleted_entries() {
        let mut k1 = b"user:1".to_vec();
        k1.extend_from_slice(&((10u64 << 8) | 1u64).to_le_bytes()); // Live, seq 10
        let mut k2 = b"user:2".to_vec();
        k2.extend_from_slice(&(11u64 << 8).to_le_bytes()); // Deleted, seq 11

        let data_blk = build_uncompressed_block(&[(&k1, b"alice"), (&k2, b"")]);
        let mut sst = Vec::new();
        let data_off = 0u64;
        let data_size = data_blk.len() as u64;
        sst.extend_from_slice(&data_blk);
        sst.push(0); // uncompressed
        sst.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder

        let mut handle = Vec::new();
        write_varint(&mut handle, data_off);
        write_varint(&mut handle, data_size);
        let index_blk = build_uncompressed_block(&[(&k2, &handle)]);
        let index_off = sst.len() as u64;
        let index_size = index_blk.len() as u64;
        sst.extend_from_slice(&index_blk);
        sst.push(0);
        sst.extend_from_slice(&0u32.to_le_bytes());

        let mut footer = Vec::new();
        write_varint(&mut footer, 0);
        write_varint(&mut footer, 0);
        write_varint(&mut footer, index_off);
        write_varint(&mut footer, index_size);
        footer.resize(FOOTER_LEN - 8, 0);
        footer.extend_from_slice(&LEVELDB_MAGIC);
        sst.extend_from_slice(&footer);

        let entries = parse_sstable_bytes(&sst).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key, b"user:1");
        assert_eq!(entries[0].value, b"alice");
        assert!(!entries[0].deleted);
        assert_eq!(entries[0].seq, 10);
        assert_eq!(entries[1].key, b"user:2");
        assert!(entries[1].deleted);
        assert_eq!(entries[1].seq, 11);
    }
}
