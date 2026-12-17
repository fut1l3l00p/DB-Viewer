//! Schema-less Protobuf wire-format parser and multi-layer BLOB decode chain
//! (`gzip` / `zlib` / `base64` / `json` / `protobuf` / `utf8`).

use std::io::Read;

use base64::Engine as _;
use flate2::read::{GzDecoder, ZlibDecoder};
use forensic_db_model::{FormatParser, ParserCapabilities};
use forensic_db_service::{DecodeNode, TreeNode};
use forensic_db_timestamp::{interpret_i64, DEFAULT_TZ_OFFSET_SECS};

pub struct ProtobufParser;

impl FormatParser for ProtobufParser {
    fn format_id(&self) -> &'static str {
        "protobuf"
    }

    fn capabilities(&self) -> ParserCapabilities {
        ParserCapabilities {
            supports_tables: false,
            supports_tree: true,
            supports_kv: false,
            supports_sql_query: false,
            supports_page_access: false,
            supports_deleted_recovery: false,
            supports_wal: false,
            supports_encryption: false,
            supports_timestamp_hints: true,
        }
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift <= 63 {
        let b = data[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

/// Attempt to decode a raw Protobuf wire message without a `.proto` schema.
/// Returns `Some(nodes)` only if the entire slice parses cleanly as valid wire fields.
pub fn decode_protobuf_wire(data: &[u8], depth: usize) -> Option<Vec<DecodeNode>> {
    if data.is_empty() || depth == 0 {
        return None;
    }
    let mut pos = 0usize;
    let mut nodes = Vec::new();
    while pos < data.len() {
        let start = pos;
        let tag = read_varint(data, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 || field_num > 536_870_911 {
            return None;
        }
        match wire_type {
            0 => {
                let val = read_varint(data, &mut pos)?;
                let mut preview = format!("{val}");
                if let Ok(as_i64) = i64::try_from(val) {
                    if let Some(best) = interpret_i64(as_i64, None, None, DEFAULT_TZ_OFFSET_SECS).first() {
                        preview = format!("{val} ({}: {})", best.label_zh, best.display_local);
                    }
                }
                nodes.push(DecodeNode {
                    kind: "protobuf_varint".to_string(),
                    label: format!("field #{field_num} (varint)"),
                    offset: start as u64,
                    len: (pos - start) as u64,
                    preview: Some(preview.clone()),
                    value: Some(preview),
                    children: Vec::new(),
                });
            }
            1 => {
                if pos + 8 > data.len() {
                    return None;
                }
                let raw = u64::from_le_bytes(data[pos..pos + 8].try_into().ok()?);
                let f = f64::from_bits(raw);
                pos += 8;
                let text = format!("u64={raw} / f64={f:.6}");
                nodes.push(DecodeNode {
                    kind: "protobuf_fixed64".to_string(),
                    label: format!("field #{field_num} (fixed64)"),
                    offset: start as u64,
                    len: (pos - start) as u64,
                    preview: Some(text.clone()),
                    value: Some(text),
                    children: Vec::new(),
                });
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?).ok()?;
                if pos.checked_add(len)? > data.len() {
                    return None;
                }
                let slice = &data[pos..pos + len];
                pos += len;
                let children = if depth > 1 {
                    decode_protobuf_wire(slice, depth - 1).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let (preview, value) = if !children.is_empty() {
                    (Some(format!("nested message ({} fields)", children.len())), None)
                } else if let Ok(s) = std::str::from_utf8(slice) {
                    if !s.bytes().any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') {
                        (Some(s.chars().take(80).collect()), Some(s.to_string()))
                    } else {
                        (Some(format!("bytes ({len} B)")), None)
                    }
                } else {
                    (Some(format!("bytes ({len} B)")), None)
                };
                nodes.push(DecodeNode {
                    kind: "protobuf_len_delim".to_string(),
                    label: format!("field #{field_num} (len={len})"),
                    offset: start as u64,
                    len: (pos - start) as u64,
                    preview,
                    value,
                    children,
                });
            }
            5 => {
                if pos + 4 > data.len() {
                    return None;
                }
                let raw = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?);
                let f = f32::from_bits(raw);
                pos += 4;
                let text = format!("u32={raw} / f32={f:.6}");
                nodes.push(DecodeNode {
                    kind: "protobuf_fixed32".to_string(),
                    label: format!("field #{field_num} (fixed32)"),
                    offset: start as u64,
                    len: (pos - start) as u64,
                    preview: Some(text.clone()),
                    value: Some(text),
                    children: Vec::new(),
                });
            }
            _ => return None,
        }
    }
    if nodes.is_empty() {
        None
    } else {
        Some(nodes)
    }
}

/// Convert decoded Protobuf nodes into a `TreeNode` for UI tree inspection.
pub fn protobuf_to_tree(data: &[u8]) -> Option<TreeNode> {
    let nodes = decode_protobuf_wire(data, 6)?;
    fn convert(node: &DecodeNode) -> TreeNode {
        TreeNode {
            key: node.label.clone(),
            value_type: node.kind.clone(),
            display_value: node
                .value
                .clone()
                .or_else(|| node.preview.clone())
                .unwrap_or_default(),
            raw_value: node.value.clone(),
            children: node.children.iter().map(convert).collect(),
        }
    }
    Some(TreeNode {
        key: "protobuf".to_string(),
        value_type: "message".to_string(),
        display_value: format!("{} 字段", nodes.len()),
        raw_value: None,
        children: nodes.iter().map(convert).collect(),
    })
}

const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: usize = 100;
const MAX_DECODE_NODES: usize = 256;
const MAX_DECODE_TEXT_CHARS: usize = 16_384;

fn bounded_decompress<R: Read>(mut reader: R, compressed_len: usize) -> Option<(Vec<u8>, bool)> {
    let ratio_cap = compressed_len
        .saturating_mul(MAX_COMPRESSION_RATIO)
        .max(64 * 1024);
    let cap = MAX_DECOMPRESSED_BYTES.min(ratio_cap);
    let mut out = Vec::new();
    let mut limited = reader.by_ref().take((cap + 1) as u64);
    if limited.read_to_end(&mut out).is_err() || out.is_empty() {
        return None;
    }
    let truncated = out.len() > cap;
    if truncated {
        out.truncate(cap);
    }
    Some((out, truncated))
}

fn truncate_utf8_preview(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.chars().take(MAX_DECODE_TEXT_CHARS).collect())
}

/// Multi-layer automatic BLOB decode chain (e.g., Apple NoteStore `gzip -> protobuf`).
///
/// Enforces input size, decompression byte/ratio budgets, and total node budgets
/// across all layers (including nested Base64 and Protobuf) to defend against bombs.
pub fn decode_blob_chain(data: &[u8], max_depth: usize) -> Vec<DecodeNode> {
    if data.len() > MAX_DECOMPRESSED_BYTES {
        return vec![DecodeNode {
            kind: "truncated".to_string(),
            label: format!(
                "输入体积 ({} B) 超过解码上限 ({} MiB)，已跳过自动解码",
                data.len(),
                MAX_DECOMPRESSED_BYTES / (1024 * 1024)
            ),
            offset: 0,
            len: data.len() as u64,
            preview: Some("input exceeds decode budget".to_string()),
            value: None,
            children: Vec::new(),
        }];
    }
    let mut budget = MAX_DECODE_NODES;
    decode_blob_chain_budgeted(data, max_depth, &mut budget)
}

fn decode_blob_chain_budgeted(
    data: &[u8],
    max_depth: usize,
    node_budget: &mut usize,
) -> Vec<DecodeNode> {
    if data.is_empty() || max_depth == 0 || *node_budget == 0 {
        return Vec::new();
    }
    *node_budget = node_budget.saturating_sub(1);
    let mut out = Vec::new();

    // 1. Gzip (bounded against zip bombs)
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        if let Some((inflated, truncated)) = bounded_decompress(GzDecoder::new(data), data.len()) {
            let children = if truncated {
                Vec::new()
            } else {
                decode_blob_chain_budgeted(&inflated, max_depth - 1, node_budget)
            };
            let suffix = if truncated { " [已达解压预算上限，已截断]" } else { "" };
            out.push(DecodeNode {
                kind: "gzip".to_string(),
                label: format!("Gzip 解压 ({} B → {} B){suffix}", data.len(), inflated.len()),
                offset: 0,
                len: data.len() as u64,
                preview: Some(format!("{} bytes{suffix}", inflated.len())),
                value: truncate_utf8_preview(&inflated),
                children,
            });
            return out;
        }
    }

    // 2. Zlib (bounded against zip bombs)
    if data.len() >= 2 && data[0] == 0x78 && matches!(data[1], 0x01 | 0x5e | 0x9c | 0xda) {
        if let Some((inflated, truncated)) = bounded_decompress(ZlibDecoder::new(data), data.len()) {
            let children = if truncated {
                Vec::new()
            } else {
                decode_blob_chain_budgeted(&inflated, max_depth - 1, node_budget)
            };
            let suffix = if truncated { " [已达解压预算上限，已截断]" } else { "" };
            out.push(DecodeNode {
                kind: "zlib".to_string(),
                label: format!("Zlib 解压 ({} B → {} B){suffix}", data.len(), inflated.len()),
                offset: 0,
                len: data.len() as u64,
                preview: Some(format!("{} bytes{suffix}", inflated.len())),
                value: truncate_utf8_preview(&inflated),
                children,
            });
            return out;
        }
    }

    // 3. Binary plist marker
    if data.len() >= 8 && &data[..8] == b"bplist00" {
        out.push(DecodeNode {
            kind: "bplist00".to_string(),
            label: format!("内嵌 Apple bplist00 ({} B)", data.len()),
            offset: 0,
            len: data.len() as u64,
            preview: Some("bplist00 binary property list".to_string()),
            value: None,
            children: Vec::new(),
        });
        return out;
    }

    // 4. UTF-8 JSON or Base64
    if let Ok(text) = std::str::from_utf8(data) {
        let trimmed = text.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
        {
            out.push(DecodeNode {
                kind: "json".to_string(),
                label: format!("JSON ({} B)", data.len()),
                offset: 0,
                len: data.len() as u64,
                preview: Some(trimmed.chars().take(120).collect()),
                value: Some(trimmed.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                children: Vec::new(),
            });
            return out;
        }
        if trimmed.len() >= 16
            && trimmed.len().is_multiple_of(4)
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
                if !decoded.is_empty() && decoded.len() <= MAX_DECOMPRESSED_BYTES {
                    let children =
                        decode_blob_chain_budgeted(&decoded, max_depth - 1, node_budget);
                    out.push(DecodeNode {
                        kind: "base64".to_string(),
                        label: format!("Base64 解码 ({} B → {} B)", data.len(), decoded.len()),
                        offset: 0,
                        len: data.len() as u64,
                        preview: std::str::from_utf8(&decoded)
                            .ok()
                            .map(|s| s.chars().take(80).collect()),
                        value: truncate_utf8_preview(&decoded),
                        children,
                    });
                    return out;
                }
            }
        }
    }

    // 5. Protobuf wire format (bounded by shared node_budget)
    if let Some(mut pb_nodes) = decode_protobuf_wire(data, max_depth) {
        let cap = (*node_budget).max(1);
        let truncated = pb_nodes.len() > cap;
        if truncated {
            pb_nodes.truncate(cap);
        }
        *node_budget = node_budget.saturating_sub(pb_nodes.len());
        let suffix = if truncated { " [节点数已截断]" } else { "" };
        out.push(DecodeNode {
            kind: "protobuf".to_string(),
            label: format!("Protobuf 消息 ({} 个字段){suffix}", pb_nodes.len()),
            offset: 0,
            len: data.len() as u64,
            preview: Some(format!("{} fields{suffix}", pb_nodes.len())),
            value: None,
            children: pb_nodes,
        });
        return out;
    }

    // 6. Plain UTF-8 text
    if let Ok(text) = std::str::from_utf8(data) {
        if !text.bytes().any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') {
            out.push(DecodeNode {
                kind: "utf8".to_string(),
                label: format!("UTF-8 文本 ({} B)", data.len()),
                offset: 0,
                len: data.len() as u64,
                preview: Some(text.chars().take(120).collect()),
                value: Some(text.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                children: Vec::new(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn decodes_gzip_wrapped_protobuf_chain() {
        // Protobuf: field #1 string "hello", field #2 varint 1700000000
        let mut pb = vec![0x0a, 0x05];
        pb.extend_from_slice(b"hello");
        pb.push(0x10);
        // varint 1700000000 = 0x6553f100 -> 80 e2 cf aa 06
        pb.extend_from_slice(&[0x80, 0xe2, 0xcf, 0xaa, 0x06]);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&pb).unwrap();
        let gz = enc.finish().unwrap();

        let chain = decode_blob_chain(&gz, 4);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].kind, "gzip");
        assert_eq!(chain[0].children.len(), 1);
        assert_eq!(chain[0].children[0].kind, "protobuf");
        assert_eq!(chain[0].children[0].children.len(), 2);
        assert_eq!(chain[0].children[0].children[0].value.as_deref(), Some("hello"));
    }

    #[test]
    fn gzip_bomb_is_bounded_and_truncated() {
        let zeros = vec![0u8; 256 * 1024];
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&zeros).unwrap();
        let gz = enc.finish().unwrap();
        assert!(gz.len() < 1024, "expected high compression ratio");

        let chain = decode_blob_chain(&gz, 4);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].kind, "gzip");
        assert!(
            chain[0].label.contains("已截断"),
            "expected truncation marker on bomb, got: {}",
            chain[0].label
        );
    }
}
