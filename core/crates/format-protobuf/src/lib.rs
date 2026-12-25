//! Schema-less Protobuf wire-format parser and multi-layer BLOB decode chain
//! (`gzip` / `zlib` / `zstd` / `lz4` / `brotli` / `bplist00` / `NSKeyedArchiver` /
//! `base64` / `hex` / `url` / `unicode_escape` / `json` / `protobuf` / `cbor` /
//! `msgpack` / `utf8`), plus optional `FileDescriptorSet` (`.binpb`) schema-aware
//! decoding via `prost-reflect`.

mod extra_decoders;

pub use extra_decoders::{
    decode_bplist_node, decode_brotli_bounded, decode_cbor_node, decode_hex_text_bytes,
    decode_lz4_frame_bounded, decode_msgpack_node, decode_protobuf_with_descriptor,
    decode_unicode_escape_text, decode_url_percent_text, decode_zstd_bounded,
    list_descriptor_messages,
};

use std::io::Read;

use base64::Engine as _;
use flate2::read::{GzDecoder, ZlibDecoder};
use futileviewer_model::{FormatParser, ParserCapabilities};
use futileviewer_service::{DecodeNode, TreeNode};
use futileviewer_timestamp::{interpret_i64, DEFAULT_TZ_OFFSET_SECS};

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

    // 3. Zstandard frame (bounded against bombs)
    if let Some((inflated, truncated)) = extra_decoders::decode_zstd_bounded(data) {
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
            kind: "zstd".to_string(),
            label: format!(
                "Zstd 解压 ({} B → {} B){suffix}",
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

    // 4. LZ4 frame (bounded against bombs)
    if let Some((inflated, truncated)) = extra_decoders::decode_lz4_frame_bounded(data) {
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
            kind: "lz4".to_string(),
            label: format!("LZ4 解压 ({} B → {} B){suffix}", data.len(), inflated.len()),
            offset: 0,
            len: data.len() as u64,
            preview: Some(format!("{} bytes{suffix}", inflated.len())),
            value: truncate_utf8_preview(&inflated),
            children,
        });
        return out;
    }

    // 5. Binary plist & NSKeyedArchiver expansion
    if data.len() >= 8 && &data[..8] == b"bplist00" {
        if let Some(node) = extra_decoders::decode_bplist_node(data, max_depth, node_budget) {
            out.push(node);
            return out;
        }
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
        // Check Hex BEFORE Base64 because hex strings whose length is a multiple of 4
        // also satisfy the Base64 alphabet check.
        if *node_budget > 0 {
            if let Some(hex_bytes) = extra_decoders::decode_hex_text_bytes(trimmed) {
                let children = if max_depth > 1 {
                    decode_blob_chain_budgeted(&hex_bytes, max_depth - 1, node_budget)
                } else {
                    Vec::new()
                };
                out.push(DecodeNode {
                    kind: "hex_decode".to_string(),
                    label: format!("Hex 解码 ({} 字符 → {} B)", trimmed.len(), hex_bytes.len()),
                    offset: 0,
                    len: data.len() as u64,
                    preview: std::str::from_utf8(&hex_bytes)
                        .ok()
                        .map(|s| s.chars().take(120).collect()),
                    value: truncate_utf8_preview(&hex_bytes),
                    children,
                });
                return out;
            }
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

    // 6. Plain UTF-8 text (checked before CBOR/MessagePack to avoid ASCII false positives)
    if let Ok(text) = std::str::from_utf8(data) {
        if !text
            .bytes()
            .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
        {
            let mut children = Vec::new();
            if *node_budget > 0 {
                if let Some(url_decoded) = extra_decoders::decode_url_percent_text(text) {
                    *node_budget = node_budget.saturating_sub(1);
                    let capped: String = url_decoded.chars().take(MAX_DECODE_TEXT_CHARS).collect();
                    children.push(DecodeNode {
                        kind: "url_decode".to_string(),
                        label: format!(
                            "URL 解码 ({} → {} 字符)",
                            text.chars().count(),
                            url_decoded.chars().count()
                        ),
                        offset: 0,
                        len: data.len() as u64,
                        preview: Some(capped.chars().take(120).collect()),
                        value: Some(capped),
                        children: Vec::new(),
                    });
                }
            }
            if *node_budget > 0 {
                if let Some(uni_decoded) = extra_decoders::decode_unicode_escape_text(text) {
                    *node_budget = node_budget.saturating_sub(1);
                    let capped: String = uni_decoded.chars().take(MAX_DECODE_TEXT_CHARS).collect();
                    children.push(DecodeNode {
                        kind: "unicode_escape".to_string(),
                        label: format!(
                            "Unicode 转义解码 ({} → {} 字符)",
                            text.chars().count(),
                            uni_decoded.chars().count()
                        ),
                        offset: 0,
                        len: data.len() as u64,
                        preview: Some(capped.chars().take(120).collect()),
                        value: Some(capped),
                        children: Vec::new(),
                    });
                }
            }
            out.push(DecodeNode {
                kind: "utf8".to_string(),
                label: format!("UTF-8 文本 ({} B)", data.len()),
                offset: 0,
                len: data.len() as u64,
                preview: Some(text.chars().take(120).collect()),
                value: Some(text.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                children,
            });
            return out;
        }
    }

    // 7. Strict exact-consumption CBOR container (map/array)
    if let Some(node) = extra_decoders::decode_cbor_node(data, max_depth, node_budget) {
        out.push(node);
        return out;
    }

    // 8. Strict exact-consumption MessagePack container (map/array)
    if let Some(node) = extra_decoders::decode_msgpack_node(data, max_depth, node_budget) {
        out.push(node);
        return out;
    }

    // 9. Conservative raw Brotli stream (no magic bytes; accepts only clean container/text output)
    if let Some((inflated, truncated)) = extra_decoders::try_decode_brotli_conservative(data) {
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
            kind: "brotli".to_string(),
            label: format!(
                "Brotli 解压 ({} B → {} B){suffix}",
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

    #[test]
    fn v04_decodes_lz4_frame_cbor_msgpack_bplist_and_nskeyedarchiver() {
        // 1. LZ4 frame wrapping JSON
        let payload = br#"{"app":"notes","ok":true}"#;
        let mut lz4_buf = Vec::new();
        {
            let mut enc = lz4_flex::frame::FrameEncoder::new(&mut lz4_buf);
            enc.write_all(payload).unwrap();
            enc.finish().unwrap();
        }
        let lz4_chain = decode_blob_chain(&lz4_buf, 4);
        assert_eq!(lz4_chain.len(), 1);
        assert_eq!(lz4_chain[0].kind, "lz4");
        assert_eq!(lz4_chain[0].children[0].kind, "json");

        // 1b. Real Zstd frame wrapping JSON `{"ok":true,"src":"zstd"}`
        let zstd_bytes = [
            40u8, 181, 47, 253, 32, 24, 193, 0, 0, 123, 34, 111, 107, 34, 58, 116, 114, 117, 101,
            44, 34, 115, 114, 99, 34, 58, 34, 122, 115, 116, 100, 34, 125,
        ];
        let zstd_chain = decode_blob_chain(&zstd_bytes, 4);
        assert_eq!(zstd_chain.len(), 1);
        assert_eq!(zstd_chain[0].kind, "zstd");
        assert_eq!(zstd_chain[0].children[0].kind, "json");

        // 2. CBOR map {"k": 42}
        let cbor_bytes = [0xa1u8, 0x61, b'k', 0x18, 42];
        let cbor_chain = decode_blob_chain(&cbor_bytes, 4);
        assert_eq!(cbor_chain.len(), 1);
        assert_eq!(cbor_chain[0].kind, "cbor");
        assert_eq!(cbor_chain[0].children[0].value.as_deref(), Some("42"));

        // 3. MessagePack map {"a": "hi"}
        let msgpack_bytes = [0x81u8, 0xa1, b'a', 0xa2, b'h', b'i'];
        let mp_chain = decode_blob_chain(&msgpack_bytes, 4);
        assert_eq!(mp_chain.len(), 1);
        assert_eq!(mp_chain[0].kind, "msgpack");
        assert_eq!(mp_chain[0].children[0].value.as_deref(), Some("hi"));

        // 4. Plain bplist00 dictionary
        let mut root_dict = plist::Dictionary::new();
        root_dict.insert("title".into(), plist::Value::String("hello".into()));
        let mut bplist_buf = Vec::new();
        plist::Value::Dictionary(root_dict)
            .to_writer_binary(&mut bplist_buf)
            .unwrap();
        let bp_chain = decode_blob_chain(&bplist_buf, 4);
        assert_eq!(bp_chain.len(), 1);
        assert_eq!(bp_chain[0].kind, "bplist00");
        assert!(bp_chain[0]
            .children
            .iter()
            .any(|c| c.value.as_deref() == Some("hello")));

        // 5. NSKeyedArchiver bplist00 with CF$UID reference
        let mut top = plist::Dictionary::new();
        top.insert("root".into(), plist::Value::Uid(plist::Uid::new(1)));
        let mut arch = plist::Dictionary::new();
        arch.insert(
            "$archiver".into(),
            plist::Value::String("NSKeyedArchiver".into()),
        );
        arch.insert("$version".into(), plist::Value::Integer(100_000.into()));
        arch.insert("$top".into(), plist::Value::Dictionary(top));
        arch.insert(
            "$objects".into(),
            plist::Value::Array(vec![
                plist::Value::String("$null".into()),
                plist::Value::String("archived-note".into()),
            ]),
        );
        let mut arch_buf = Vec::new();
        plist::Value::Dictionary(arch)
            .to_writer_binary(&mut arch_buf)
            .unwrap();
        let arch_chain = decode_blob_chain(&arch_buf, 4);
        assert_eq!(arch_chain.len(), 1);
        assert_eq!(arch_chain[0].kind, "nskeyedarchiver");
        assert_eq!(
            arch_chain[0].children[0].value.as_deref(),
            Some("archived-note")
        );
    }

    #[test]
    fn v04_decodes_protobuf_with_file_descriptor_set() {
        // Minimal valid FileDescriptorSet bytes for:
        // syntax = "proto3"; package futileviewer; message Note { string title = 1; int64 ts = 2; }
        use prost_reflect::prost::Message as _;
        use prost_reflect::prost_types::{
            field_descriptor_proto::{Label, Type},
            DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
        };
        let fds = FileDescriptorSet {
            file: vec![FileDescriptorProto {
                name: Some("note.proto".to_string()),
                package: Some("futileviewer".to_string()),
                syntax: Some("proto3".to_string()),
                message_type: vec![DescriptorProto {
                    name: Some("Note".to_string()),
                    field: vec![
                        FieldDescriptorProto {
                            name: Some("title".to_string()),
                            number: Some(1),
                            label: Some(Label::Optional as i32),
                            r#type: Some(Type::String as i32),
                            json_name: Some("title".to_string()),
                            ..Default::default()
                        },
                        FieldDescriptorProto {
                            name: Some("ts".to_string()),
                            number: Some(2),
                            label: Some(Label::Optional as i32),
                            r#type: Some(Type::Int64 as i32),
                            json_name: Some("ts".to_string()),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let desc_bytes = fds.encode_to_vec();
        let msgs = list_descriptor_messages(&desc_bytes).unwrap();
        assert_eq!(msgs, vec!["futileviewer.Note".to_string()]);

        // Protobuf: title = "hello", ts = 1700000000
        let mut pb = vec![0x0a, 0x05];
        pb.extend_from_slice(b"hello");
        pb.push(0x10);
        pb.extend_from_slice(&[0x80, 0xe2, 0xcf, 0xaa, 0x06]);

        let node = decode_protobuf_with_descriptor(&pb, &desc_bytes, "futileviewer.Note").unwrap();
        assert_eq!(node.kind, "protobuf_typed");
        assert!(node
            .children
            .iter()
            .any(|c| c.label.starts_with("title:") && c.value.as_deref() == Some("hello")));
        assert!(node
            .children
            .iter()
            .any(|c| c.label.starts_with("ts:") && c.value.as_deref() == Some("1700000000")));
    }

    #[test]
    fn v04_decodes_brotli_hex_url_and_unicode_escape_previews() {
        // RFC 7932 uncompressed metablock for `{"msg":"hello futileviewer!"}`.
        let payload = br#"{"msg":"hello futileviewer!"}"#;
        let mlen_minus_1 = (payload.len() - 1) as u32;
        let mut br = Vec::new();
        let mut bits = 0u64;
        let mut nbits = 0u32;
        fn push_bits(bits: &mut u64, nbits: &mut u32, val: u32, count: u32, out: &mut Vec<u8>) {
            *bits |= u64::from(val) << *nbits;
            *nbits += count;
            while *nbits >= 8 {
                out.push((*bits & 0xff) as u8);
                *bits >>= 8;
                *nbits -= 8;
            }
        }
        push_bits(&mut bits, &mut nbits, 0, 1, &mut br); // WBITS = 16
        push_bits(&mut bits, &mut nbits, 0, 1, &mut br); // ISLAST = 0
        push_bits(&mut bits, &mut nbits, 0, 2, &mut br); // MNIBBLES = 00 (4 nibbles)
        push_bits(&mut bits, &mut nbits, mlen_minus_1, 16, &mut br); // MLEN - 1
        push_bits(&mut bits, &mut nbits, 1, 1, &mut br); // ISUNCOMPRESSED = 1
        if nbits > 0 {
            br.push((bits & 0xff) as u8);
            bits = 0;
            nbits = 0;
        }
        br.extend_from_slice(payload);
        push_bits(&mut bits, &mut nbits, 1, 1, &mut br); // ISLAST = 1
        push_bits(&mut bits, &mut nbits, 1, 1, &mut br); // ISLASTEMPTY = 1
        if nbits > 0 {
            br.push((bits & 0xff) as u8);
        }

        let (inflated, truncated) = decode_brotli_bounded(&br).expect("valid brotli stream");
        assert!(!truncated);
        assert_eq!(inflated.as_slice(), payload);

        let br_chain = decode_blob_chain(&br, 4);
        assert_eq!(br_chain.len(), 1);
        assert_eq!(br_chain[0].kind, "brotli");
        assert_eq!(br_chain[0].children[0].kind, "json");

        // Hex decode node (checked ahead of Base64 to avoid false Base64 match)
        let hex_text = b"48656c6c6f20667574696c65766965776572";
        let hex_chain = decode_blob_chain(hex_text, 4);
        assert_eq!(hex_chain[0].kind, "hex_decode");
        assert_eq!(hex_chain[0].value.as_deref(), Some("Hello futileviewer"));

        // URL percent-decode preview node
        let url_text = b"https%3A%2F%2Fexample.com%2F%E6%B5%8B%E8%AF%95";
        let url_chain = decode_blob_chain(url_text, 4);
        assert!(url_chain[0]
            .children
            .iter()
            .any(|n| n.kind == "url_decode"
                && n.value.as_deref() == Some("https://example.com/测试")));

        // Unicode escape preview node (including surrogate pair for U+1F50D)
        let uni_text = br"\u4e2d\u6587 \uD83D\uDD0D";
        let uni_chain = decode_blob_chain(uni_text, 4);
        assert!(uni_chain[0]
            .children
            .iter()
            .any(|n| n.kind == "unicode_escape" && n.value.as_deref() == Some("中文 🔍")));
    }
}
