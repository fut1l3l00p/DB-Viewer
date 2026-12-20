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

const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: usize = 100;
const MAX_DECODE_NODES: usize = 256;
const MAX_DECODE_TEXT_CHARS: usize = 16_384;
const MAX_TOTAL_PROTOBUF_TEXT_BYTES: usize = 256 * 1024;

/// Attempt to decode a raw Protobuf wire message without a `.proto` schema,
/// enforcing a shared node budget (across all nested children) and total text
/// budget during parsing so memory cannot blow up before returning.
///
/// Returns `Some((nodes, truncated))` if the slice (up to the budget stop point)
/// parses cleanly as valid wire fields.
pub fn decode_protobuf_wire_budgeted(
    data: &[u8],
    depth: usize,
    node_budget: &mut usize,
    text_budget: &mut usize,
) -> Option<(Vec<DecodeNode>, bool)> {
    if data.is_empty() || depth == 0 || *node_budget == 0 {
        return None;
    }
    let mut pos = 0usize;
    let mut nodes = Vec::new();
    let mut truncated = false;
    while pos < data.len() {
        if *node_budget == 0 {
            truncated = true;
            break;
        }
        let start = pos;
        let tag = read_varint(data, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 || field_num > 536_870_911 {
            return None;
        }
        *node_budget -= 1;
        match wire_type {
            0 => {
                let val = read_varint(data, &mut pos)?;
                let mut preview = format!("{val}");
                if let Ok(as_i64) = i64::try_from(val) {
                    if let Some(best) =
                        interpret_i64(as_i64, None, None, DEFAULT_TZ_OFFSET_SECS).first()
                    {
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
                let (children, child_truncated) = if depth > 1 && *node_budget > 0 {
                    let mut child_node_budget = *node_budget;
                    let mut child_text_budget = *text_budget;
                    match decode_protobuf_wire_budgeted(
                        slice,
                        depth - 1,
                        &mut child_node_budget,
                        &mut child_text_budget,
                    ) {
                        Some((c, c_trunc)) => {
                            *node_budget = child_node_budget;
                            *text_budget = child_text_budget;
                            (c, c_trunc)
                        }
                        None => (Vec::new(), false),
                    }
                } else {
                    (Vec::new(), false)
                };
                if child_truncated {
                    truncated = true;
                }
                let (preview, value) = if !children.is_empty() {
                    let suffix = if child_truncated { " [已截断]" } else { "" };
                    (
                        Some(format!(
                            "nested message ({} fields){suffix}",
                            children.len()
                        )),
                        None,
                    )
                } else if let Ok(s) = std::str::from_utf8(slice) {
                    if !s
                        .bytes()
                        .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
                    {
                        let char_limited: String = s.chars().take(MAX_DECODE_TEXT_CHARS).collect();
                        let was_char_truncated = char_limited.len() < s.len();
                        let bounded_val = if char_limited.len() > *text_budget {
                            let mut end = (*text_budget).min(char_limited.len());
                            while end > 0 && !char_limited.is_char_boundary(end) {
                                end -= 1;
                            }
                            truncated = true;
                            *text_budget = 0;
                            char_limited[..end].to_string()
                        } else {
                            if was_char_truncated {
                                truncated = true;
                            }
                            *text_budget = text_budget.saturating_sub(char_limited.len());
                            char_limited
                        };
                        let preview_str: String = bounded_val.chars().take(80).collect();
                        (Some(preview_str), Some(bounded_val))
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
        Some((nodes, truncated))
    }
}

/// Attempt to decode a raw Protobuf wire message without a `.proto` schema,
/// returning `(nodes, truncated)` under the default node and text budgets.
pub fn decode_protobuf_wire_with_status(
    data: &[u8],
    depth: usize,
) -> Option<(Vec<DecodeNode>, bool)> {
    let mut node_budget = MAX_DECODE_NODES;
    let mut text_budget = MAX_TOTAL_PROTOBUF_TEXT_BYTES;
    decode_protobuf_wire_budgeted(data, depth, &mut node_budget, &mut text_budget)
}

/// Attempt to decode a raw Protobuf wire message without a `.proto` schema.
/// Enforces default node and text budgets to prevent memory amplification.
pub fn decode_protobuf_wire(data: &[u8], depth: usize) -> Option<Vec<DecodeNode>> {
    decode_protobuf_wire_with_status(data, depth).map(|(nodes, _)| nodes)
}

/// Convert decoded Protobuf nodes into a `TreeNode` for UI tree inspection.
/// Surfaces budget truncation both on the root `display_value` and via a trailing marker node.
pub fn protobuf_to_tree(data: &[u8]) -> Option<TreeNode> {
    let (nodes, truncated) = decode_protobuf_wire_with_status(data, 6)?;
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
    let mut children: Vec<TreeNode> = nodes.iter().map(convert).collect();
    let suffix = if truncated {
        " [节点/文本预算已截断]"
    } else {
        ""
    };
    if truncated {
        children.push(TreeNode {
            key: "[truncated]".to_string(),
            value_type: "truncated".to_string(),
            display_value: "已达到解码节点或文本预算上限，剩余字段已截断".to_string(),
            raw_value: None,
            children: Vec::new(),
        });
    }
    Some(TreeNode {
        key: "protobuf".to_string(),
        value_type: "message".to_string(),
        display_value: format!("{} 字段{suffix}", nodes.len()),
        raw_value: None,
        children,
    })
}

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
            let suffix = if truncated {
                " [已达解压预算上限，已截断]"
            } else {
                ""
            };
            out.push(DecodeNode {
                kind: "gzip".to_string(),
                label: format!(
                    "Gzip 解压 ({} B → {} B){suffix}",
                    data.len(),
                    inflated.len()
                ),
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
        if let Some((inflated, truncated)) = bounded_decompress(ZlibDecoder::new(data), data.len())
        {
            let children = if truncated {
                Vec::new()
            } else {
                decode_blob_chain_budgeted(&inflated, max_depth - 1, node_budget)
            };
            let suffix = if truncated {
                " [已达解压预算上限，已截断]"
            } else {
                ""
            };
            out.push(DecodeNode {
                kind: "zlib".to_string(),
                label: format!(
                    "Zlib 解压 ({} B → {} B){suffix}",
                    data.len(),
                    inflated.len()
                ),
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
                    let children = decode_blob_chain_budgeted(&decoded, max_depth - 1, node_budget);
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

    // 5. Protobuf wire format (bounded INSIDE parser by shared node_budget + text_budget)
    let mut pb_text_budget = MAX_TOTAL_PROTOBUF_TEXT_BYTES;
    if let Some((pb_nodes, truncated)) =
        decode_protobuf_wire_budgeted(data, max_depth, node_budget, &mut pb_text_budget)
    {
        let suffix = if truncated {
            " [节点/文本预算已截断]"
        } else {
            ""
        };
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
        if !text
            .bytes()
            .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
        {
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
        assert_eq!(
            chain[0].children[0].children[0].value.as_deref(),
            Some("hello")
        );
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

    fn count_all_nodes(nodes: &[DecodeNode]) -> usize {
        nodes.iter().map(|n| 1 + count_all_nodes(&n.children)).sum()
    }

    #[test]
    fn v2_05_enforces_internal_node_budget_across_many_and_nested_fields() {
        // 1. Flat message with 1000 varint fields (exceeds MAX_DECODE_NODES=256).
        let mut flat = Vec::with_capacity(2000);
        for _ in 0..1000 {
            flat.push(0x08); // field #1 varint
            flat.push(0x2a); // value 42
        }
        let chain = decode_blob_chain(&flat, 4);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].kind, "protobuf");
        assert!(chain[0].label.contains("已截断"), "got: {}", chain[0].label);
        assert!(count_all_nodes(&chain[0].children) <= MAX_DECODE_NODES);

        // 2. Nested messages: 30 outer len-delimited fields each holding 20 inner varint fields (630 total).
        let mut inner = Vec::new();
        for _ in 0..20 {
            inner.push(0x08);
            inner.push(0x01);
        }
        let mut nested = Vec::new();
        for _ in 0..30 {
            nested.push(0x0a); // field #1 len-delim
            nested.push(inner.len() as u8);
            nested.extend_from_slice(&inner);
        }
        let mut budget = 64usize;
        let mut text_budget = MAX_TOTAL_PROTOBUF_TEXT_BYTES;
        let (nodes, truncated) =
            decode_protobuf_wire_budgeted(&nested, 4, &mut budget, &mut text_budget).unwrap();
        assert!(truncated);
        assert!(
            count_all_nodes(&nodes) <= 64,
            "nested total node count {} exceeded budget 64",
            count_all_nodes(&nodes)
        );
    }

    #[test]
    fn v2_05_truncates_oversized_string_field_within_budget() {
        // Build a single protobuf string field of 50,000 '#' chars (> MAX_DECODE_TEXT_CHARS=16384).
        // '#' (0x23) has wire_type=3 so it will never be misparsed as a nested protobuf message.
        let big = vec![b'#'; 50_000];
        let mut pb = vec![0x0a]; // field #1 len-delim
                                 // varint encode 50_000 = 0xC350 -> 0xd0, 0x86, 0x03
        pb.extend_from_slice(&[0xd0, 0x86, 0x03]);
        pb.extend_from_slice(&big);

        let chain = decode_blob_chain(&pb, 4);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].kind, "protobuf");
        assert!(chain[0].label.contains("已截断"), "got: {}", chain[0].label);
        let val = chain[0].children[0].value.as_deref().unwrap();
        assert_eq!(val.len(), MAX_DECODE_TEXT_CHARS);

        // V3-08: protobuf_to_tree must also surface truncation metadata.
        let tree = protobuf_to_tree(&pb).expect("protobuf_to_tree");
        assert!(
            tree.display_value.contains("已截断"),
            "got: {}",
            tree.display_value
        );
        assert!(tree.children.iter().any(|c| c.value_type == "truncated"));
    }
}
