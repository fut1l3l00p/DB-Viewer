//! Extended pure-Rust, budget-bounded BLOB decoders for forensic payloads:
//! - Zstandard (`zstd`) and LZ4 Frame (`lz4`) decompression (with bomb guards)
//! - Binary plist (`bplist00`) recursive expansion & `NSKeyedArchiver` `$objects` dereferencing
//! - CBOR (RFC 8949) and MessagePack exact-consumption structural decoders
//! - Protobuf `FileDescriptorSet` (`.binpb`) schema-aware decoding via `prost-reflect`

use std::collections::HashSet;
use std::io::Cursor;

use futileviewer_service::DecodeNode;
use lz4_flex::frame::FrameDecoder;
use prost_reflect::prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, ReflectMessage, Value as PbValue};
use ruzstd::decoding::StreamingDecoder;

use crate::{bounded_decompress, truncate_utf8_preview, MAX_DECODE_TEXT_CHARS};

/// Zstandard magic bytes (`0x28 0xB5 0x2F 0xFD`).
pub fn is_zstd_frame(data: &[u8]) -> bool {
    data.len() >= 4 && data[..4] == [0x28, 0xb5, 0x2f, 0xfd]
}

/// Bounded Zstandard frame decompression.
pub fn decode_zstd_bounded(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    if !is_zstd_frame(data) {
        return None;
    }
    let decoder = StreamingDecoder::new(data).ok()?;
    bounded_decompress(decoder, data.len())
}

/// LZ4 frame format magic bytes (`0x04 0x22 0x4D 0x18`).
pub fn is_lz4_frame(data: &[u8]) -> bool {
    data.len() >= 4 && data[..4] == [0x04, 0x22, 0x4d, 0x18]
}

/// Bounded LZ4 frame decompression.
pub fn decode_lz4_frame_bounded(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    if !is_lz4_frame(data) {
        return None;
    }
    let decoder = FrameDecoder::new(data);
    bounded_decompress(decoder, data.len())
}

/// Expand a binary property list (`bplist00`) into a tree of [`DecodeNode`].
/// Detects `NSKeyedArchiver` payloads (`$archiver`, `$objects`, `$top`) and
/// dereferences `CF$UID` links with cycle and node/depth budget protection.
pub fn decode_bplist_node(
    data: &[u8],
    max_depth: usize,
    node_budget: &mut usize,
) -> Option<DecodeNode> {
    if data.len() < 8 || &data[..8] != b"bplist00" {
        return None;
    }
    let value = plist::Value::from_reader(Cursor::new(data)).ok()?;

    if let Some(dict) = value.as_dictionary() {
        let is_keyed = dict
            .get("$archiver")
            .and_then(plist::Value::as_string)
            .is_some_and(|s| s == "NSKeyedArchiver");
        if is_keyed {
            if let (Some(objects), Some(top)) = (
                dict.get("$objects").and_then(plist::Value::as_array),
                dict.get("$top").and_then(plist::Value::as_dictionary),
            ) {
                let mut children = Vec::new();
                for (k, v) in top {
                    if *node_budget == 0 {
                        break;
                    }
                    let mut visited = HashSet::new();
                    children.push(resolve_nskeyed_value(
                        k,
                        v,
                        objects,
                        max_depth.saturating_sub(1),
                        node_budget,
                        &mut visited,
                    ));
                }
                return Some(DecodeNode {
                    kind: "nskeyedarchiver".to_string(),
                    label: format!(
                        "NSKeyedArchiver 归档 ({} 个对象, {} 个顶层键)",
                        objects.len(),
                        top.len()
                    ),
                    offset: 0,
                    len: data.len() as u64,
                    preview: Some(format!(
                        "NSKeyedArchiver: {} objects, {} top keys",
                        objects.len(),
                        top.len()
                    )),
                    value: None,
                    children,
                });
            }
        }
    }

    let node = plist_value_to_node("root", &value, max_depth, node_budget);
    Some(DecodeNode {
        kind: "bplist00".to_string(),
        label: format!("Apple bplist00 ({} B)", data.len()),
        offset: 0,
        len: data.len() as u64,
        preview: node.preview.clone(),
        value: node.value.clone(),
        children: if node.children.is_empty() {
            vec![node]
        } else {
            node.children
        },
    })
}

fn resolve_nskeyed_value(
    key: &str,
    value: &plist::Value,
    objects: &[plist::Value],
    depth: usize,
    node_budget: &mut usize,
    visited: &mut HashSet<usize>,
) -> DecodeNode {
    if *node_budget == 0 {
        return truncated_node(key);
    }
    *node_budget = node_budget.saturating_sub(1);

    // Dereference plist::Uid (CF$UID)
    if let Some(uid) = value.as_uid() {
        let idx = uid.get() as usize;
        if idx >= objects.len() {
            return leaf_node("uid_oob", format!("{key}: UID({idx}) [越界]"), None);
        }
        if !visited.insert(idx) {
            return leaf_node("uid_cycle", format!("{key}: UID({idx}) [循环引用]"), None);
        }
        let resolved = if depth == 0 {
            leaf_node("uid_ref", format!("{key} → UID({idx})"), None)
        } else {
            resolve_nskeyed_value(
                &format!("{key} (#{idx})"),
                &objects[idx],
                objects,
                depth - 1,
                node_budget,
                visited,
            )
        };
        visited.remove(&idx);
        return resolved;
    }

    match value {
        plist::Value::Dictionary(dict) if depth > 0 => {
            // NSKeyedArchiver wraps class names under `$class`
            let class_name = dict
                .get("$class")
                .and_then(plist::Value::as_uid)
                .and_then(|u| objects.get(u.get() as usize))
                .and_then(plist::Value::as_dictionary)
                .and_then(|d| d.get("$classname"))
                .and_then(plist::Value::as_string);

            // Common NS.string / NS.keys+NS.objects / NS.objects shortcuts
            if let Some(s) = dict.get("NS.string").and_then(plist::Value::as_string) {
                let preview: String = s.chars().take(120).collect();
                let label_cls = class_name.unwrap_or("NSString");
                return DecodeNode {
                    kind: "ns_string".to_string(),
                    label: format!("{key} ({label_cls}): {preview}"),
                    offset: 0,
                    len: s.len() as u64,
                    preview: Some(preview),
                    value: Some(s.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                    children: Vec::new(),
                };
            }
            if let (Some(keys), Some(vals)) = (
                dict.get("NS.keys").and_then(plist::Value::as_array),
                dict.get("NS.objects").and_then(plist::Value::as_array),
            ) {
                let mut children = Vec::new();
                for (k_ref, v_ref) in keys.iter().zip(vals.iter()) {
                    if *node_budget == 0 {
                        children.push(truncated_node("..."));
                        break;
                    }
                    let k_name = resolve_key_label(k_ref, objects);
                    children.push(resolve_nskeyed_value(
                        &k_name,
                        v_ref,
                        objects,
                        depth - 1,
                        node_budget,
                        visited,
                    ));
                }
                let cls = class_name.unwrap_or("NSDictionary");
                return DecodeNode {
                    kind: "ns_dict".to_string(),
                    label: format!("{key} ({cls}, {} 项)", children.len()),
                    offset: 0,
                    len: 0,
                    preview: Some(format!("{cls} ({} entries)", children.len())),
                    value: None,
                    children,
                };
            }
            if let Some(items) = dict.get("NS.objects").and_then(plist::Value::as_array) {
                let mut children = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    if *node_budget == 0 {
                        children.push(truncated_node("..."));
                        break;
                    }
                    children.push(resolve_nskeyed_value(
                        &format!("[{i}]"),
                        item,
                        objects,
                        depth - 1,
                        node_budget,
                        visited,
                    ));
                }
                let cls = class_name.unwrap_or("NSArray");
                return DecodeNode {
                    kind: "ns_array".to_string(),
                    label: format!("{key} ({cls}, {} 项)", children.len()),
                    offset: 0,
                    len: 0,
                    preview: Some(format!("{cls} ({} items)", children.len())),
                    value: None,
                    children,
                };
            }

            let mut children = Vec::new();
            for (k, v) in dict {
                if k == "$class" {
                    continue;
                }
                if *node_budget == 0 {
                    children.push(truncated_node("..."));
                    break;
                }
                children.push(resolve_nskeyed_value(
                    k,
                    v,
                    objects,
                    depth - 1,
                    node_budget,
                    visited,
                ));
            }
            let cls = class_name.map(|c| format!(" ({c})")).unwrap_or_default();
            DecodeNode {
                kind: "dict".to_string(),
                label: format!("{key}{cls} ({} 键)", children.len()),
                offset: 0,
                len: 0,
                preview: Some(format!("{} keys", children.len())),
                value: None,
                children,
            }
        }
        plist::Value::Array(items) if depth > 0 => {
            let mut children = Vec::new();
            for (i, item) in items.iter().enumerate() {
                if *node_budget == 0 {
                    children.push(truncated_node("..."));
                    break;
                }
                children.push(resolve_nskeyed_value(
                    &format!("[{i}]"),
                    item,
                    objects,
                    depth - 1,
                    node_budget,
                    visited,
                ));
            }
            DecodeNode {
                kind: "array".to_string(),
                label: format!("{key} ([{}])", children.len()),
                offset: 0,
                len: 0,
                preview: Some(format!("{} items", children.len())),
                value: None,
                children,
            }
        }
        other => plist_value_to_node(key, other, depth, node_budget),
    }
}

fn resolve_key_label(key_val: &plist::Value, objects: &[plist::Value]) -> String {
    if let Some(uid) = key_val.as_uid() {
        if let Some(target) = objects.get(uid.get() as usize) {
            if let Some(s) = target.as_string() {
                return s.to_string();
            }
            return format!("UID({})", uid.get());
        }
    }
    key_val
        .as_string()
        .map(str::to_string)
        .unwrap_or_else(|| "key".to_string())
}

fn plist_value_to_node(
    key: &str,
    value: &plist::Value,
    depth: usize,
    node_budget: &mut usize,
) -> DecodeNode {
    match value {
        plist::Value::String(s) => {
            let preview: String = s.chars().take(120).collect();
            DecodeNode {
                kind: "string".to_string(),
                label: format!("{key}: \"{preview}\""),
                offset: 0,
                len: s.len() as u64,
                preview: Some(preview),
                value: Some(s.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                children: Vec::new(),
            }
        }
        plist::Value::Integer(i) => {
            let s = i.to_string();
            leaf_node("integer", format!("{key}: {s}"), Some(s))
        }
        plist::Value::Real(f) => {
            let s = format!("{f}");
            leaf_node("real", format!("{key}: {s}"), Some(s))
        }
        plist::Value::Boolean(b) => {
            let s = b.to_string();
            leaf_node("boolean", format!("{key}: {s}"), Some(s))
        }
        plist::Value::Date(d) => {
            let s = d.to_xml_format();
            leaf_node("date", format!("{key}: {s}"), Some(s))
        }
        plist::Value::Uid(u) => {
            let s = format!("UID({})", u.get());
            leaf_node("uid", format!("{key}: {s}"), Some(s))
        }
        plist::Value::Data(bytes) => DecodeNode {
            kind: "data".to_string(),
            label: format!("{key}: <{} B data>", bytes.len()),
            offset: 0,
            len: bytes.len() as u64,
            preview: truncate_utf8_preview(bytes),
            value: truncate_utf8_preview(bytes),
            children: Vec::new(),
        },
        plist::Value::Array(items) => {
            let mut children = Vec::new();
            if depth > 0 {
                for (i, item) in items.iter().enumerate() {
                    if *node_budget == 0 {
                        children.push(truncated_node("..."));
                        break;
                    }
                    *node_budget = node_budget.saturating_sub(1);
                    children.push(plist_value_to_node(
                        &format!("[{i}]"),
                        item,
                        depth - 1,
                        node_budget,
                    ));
                }
            }
            DecodeNode {
                kind: "array".to_string(),
                label: format!("{key}: Array ({})", items.len()),
                offset: 0,
                len: 0,
                preview: Some(format!("{} items", items.len())),
                value: None,
                children,
            }
        }
        plist::Value::Dictionary(dict) => {
            let mut children = Vec::new();
            if depth > 0 {
                for (k, v) in dict {
                    if *node_budget == 0 {
                        children.push(truncated_node("..."));
                        break;
                    }
                    *node_budget = node_budget.saturating_sub(1);
                    children.push(plist_value_to_node(k, v, depth - 1, node_budget));
                }
            }
            DecodeNode {
                kind: "dict".to_string(),
                label: format!("{key}: Dict ({})", dict.len()),
                offset: 0,
                len: 0,
                preview: Some(format!("{} keys", dict.len())),
                value: None,
                children,
            }
        }
        _ => leaf_node("plist_other", key.to_string(), None),
    }
}

/// Strictly decode a CBOR (RFC 8949) container (`array` or `map`) that consumes
/// 100% of `data`, minimizing false positives on arbitrary binary blobs.
pub fn decode_cbor_node(
    data: &[u8],
    max_depth: usize,
    node_budget: &mut usize,
) -> Option<DecodeNode> {
    if data.len() < 2 || max_depth == 0 || *node_budget == 0 {
        return None;
    }
    let major = data[0] >> 5;
    // Require root to be array (4) or map (5) to avoid false positives on scalar bytes.
    if !matches!(major, 4 | 5) {
        return None;
    }
    let mut pos = 0usize;
    let mut local_budget = *node_budget;
    let node = read_cbor_item("root", data, &mut pos, max_depth, &mut local_budget)?;
    if pos != data.len() {
        return None;
    }
    *node_budget = local_budget;
    Some(DecodeNode {
        kind: "cbor".to_string(),
        label: format!("CBOR ({} B, {})", data.len(), node.label),
        offset: 0,
        len: data.len() as u64,
        preview: node.preview,
        value: node.value,
        children: node.children,
    })
}

fn read_cbor_arg(data: &[u8], pos: &mut usize, additional: u8) -> Option<u64> {
    match additional {
        0..=23 => Some(u64::from(additional)),
        24 => {
            let b = *data.get(*pos)?;
            *pos += 1;
            Some(u64::from(b))
        }
        25 => {
            let slice = data.get(*pos..*pos + 2)?;
            *pos += 2;
            Some(u64::from(u16::from_be_bytes([slice[0], slice[1]])))
        }
        26 => {
            let slice = data.get(*pos..*pos + 4)?;
            *pos += 4;
            Some(u64::from(u32::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3],
            ])))
        }
        27 => {
            let slice = data.get(*pos..*pos + 8)?;
            *pos += 8;
            Some(u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]))
        }
        _ => None, // indefinite / reserved unsupported here
    }
}

fn read_cbor_item(
    key: &str,
    data: &[u8],
    pos: &mut usize,
    depth: usize,
    budget: &mut usize,
) -> Option<DecodeNode> {
    if *budget == 0 {
        return Some(truncated_node(key));
    }
    *budget = budget.saturating_sub(1);
    let start = *pos;
    let initial = *data.get(*pos)?;
    *pos += 1;
    let major = initial >> 5;
    let add = initial & 0x1f;
    match major {
        0 => {
            let n = read_cbor_arg(data, pos, add)?;
            let s = n.to_string();
            Some(DecodeNode {
                kind: "uint".to_string(),
                label: format!("{key}: {s}"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(s.clone()),
                value: Some(s),
                children: Vec::new(),
            })
        }
        1 => {
            let n = read_cbor_arg(data, pos, add)?;
            let signed = -1i128 - i128::from(n);
            let s = signed.to_string();
            Some(DecodeNode {
                kind: "int".to_string(),
                label: format!("{key}: {s}"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(s.clone()),
                value: Some(s),
                children: Vec::new(),
            })
        }
        2 => {
            let n = usize::try_from(read_cbor_arg(data, pos, add)?).ok()?;
            let slice = data.get(*pos..pos.checked_add(n)?)?;
            *pos += n;
            Some(DecodeNode {
                kind: "bytes".to_string(),
                label: format!("{key}: <{n} B>"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: truncate_utf8_preview(slice),
                value: truncate_utf8_preview(slice),
                children: Vec::new(),
            })
        }
        3 => {
            let n = usize::try_from(read_cbor_arg(data, pos, add)?).ok()?;
            let slice = data.get(*pos..pos.checked_add(n)?)?;
            let text = std::str::from_utf8(slice).ok()?;
            *pos += n;
            let preview: String = text.chars().take(120).collect();
            Some(DecodeNode {
                kind: "text".to_string(),
                label: format!("{key}: \"{preview}\""),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(preview),
                value: Some(text.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                children: Vec::new(),
            })
        }
        4 => {
            if depth == 0 {
                return None;
            }
            let count = usize::try_from(read_cbor_arg(data, pos, add)?).ok()?;
            if count > data.len() {
                return None;
            }
            let mut children = Vec::with_capacity(count.min(64));
            for i in 0..count {
                if *budget == 0 {
                    children.push(truncated_node("..."));
                    break;
                }
                children.push(read_cbor_item(
                    &format!("[{i}]"),
                    data,
                    pos,
                    depth - 1,
                    budget,
                )?);
            }
            Some(DecodeNode {
                kind: "array".to_string(),
                label: format!("Array ({count})"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(format!("{count} items")),
                value: None,
                children,
            })
        }
        5 => {
            if depth == 0 {
                return None;
            }
            let count = usize::try_from(read_cbor_arg(data, pos, add)?).ok()?;
            if count.saturating_mul(2) > data.len() {
                return None;
            }
            let mut children = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                if *budget == 0 {
                    children.push(truncated_node("..."));
                    break;
                }
                let k_node = read_cbor_item("key", data, pos, depth - 1, budget)?;
                let k_label = k_node.value.clone().unwrap_or_else(|| k_node.label.clone());
                children.push(read_cbor_item(&k_label, data, pos, depth - 1, budget)?);
            }
            Some(DecodeNode {
                kind: "map".to_string(),
                label: format!("Map ({count})"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(format!("{count} entries")),
                value: None,
                children,
            })
        }
        6 => {
            let _tag = read_cbor_arg(data, pos, add)?;
            read_cbor_item(key, data, pos, depth.saturating_sub(1), budget)
        }
        7 => match add {
            20 => Some(leaf_node(
                "bool",
                format!("{key}: false"),
                Some("false".into()),
            )),
            21 => Some(leaf_node(
                "bool",
                format!("{key}: true"),
                Some("true".into()),
            )),
            22 => Some(leaf_node(
                "null",
                format!("{key}: null"),
                Some("null".into()),
            )),
            23 => Some(leaf_node("undefined", format!("{key}: undefined"), None)),
            26 => {
                let s = data.get(*pos..*pos + 4)?;
                *pos += 4;
                let f = f32::from_be_bytes([s[0], s[1], s[2], s[3]]);
                let txt = format!("{f}");
                Some(leaf_node("float32", format!("{key}: {txt}"), Some(txt)))
            }
            27 => {
                let s = data.get(*pos..*pos + 8)?;
                *pos += 8;
                let f = f64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
                let txt = format!("{f}");
                Some(leaf_node("float64", format!("{key}: {txt}"), Some(txt)))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Strictly decode a MessagePack container (`array` or `map`) consuming 100% of `data`.
pub fn decode_msgpack_node(
    data: &[u8],
    max_depth: usize,
    node_budget: &mut usize,
) -> Option<DecodeNode> {
    if data.len() < 2 || max_depth == 0 || *node_budget == 0 {
        return None;
    }
    let first = data[0];
    let is_container = (0x80..=0x9f).contains(&first) || matches!(first, 0xdc..=0xdf);
    if !is_container {
        return None;
    }
    let mut pos = 0usize;
    let mut local_budget = *node_budget;
    let node = read_msgpack_item("root", data, &mut pos, max_depth, &mut local_budget)?;
    if pos != data.len() {
        return None;
    }
    *node_budget = local_budget;
    Some(DecodeNode {
        kind: "msgpack".to_string(),
        label: format!("MessagePack ({} B, {})", data.len(), node.label),
        offset: 0,
        len: data.len() as u64,
        preview: node.preview,
        value: node.value,
        children: node.children,
    })
}

fn read_be_u16(data: &[u8], pos: &mut usize) -> Option<usize> {
    let s = data.get(*pos..*pos + 2)?;
    *pos += 2;
    Some(usize::from(u16::from_be_bytes([s[0], s[1]])))
}

fn read_be_u32(data: &[u8], pos: &mut usize) -> Option<usize> {
    let s = data.get(*pos..*pos + 4)?;
    *pos += 4;
    usize::try_from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])).ok()
}

fn read_msgpack_item(
    key: &str,
    data: &[u8],
    pos: &mut usize,
    depth: usize,
    budget: &mut usize,
) -> Option<DecodeNode> {
    if *budget == 0 {
        return Some(truncated_node(key));
    }
    *budget = budget.saturating_sub(1);
    let start = *pos;
    let tag = *data.get(*pos)?;
    *pos += 1;

    match tag {
        0x00..=0x7f => {
            let s = tag.to_string();
            Some(leaf_node("uint", format!("{key}: {s}"), Some(s)))
        }
        0xe0..=0xff => {
            let s = (tag as i8).to_string();
            Some(leaf_node("int", format!("{key}: {s}"), Some(s)))
        }
        0xc0 => Some(leaf_node(
            "null",
            format!("{key}: null"),
            Some("null".into()),
        )),
        0xc2 => Some(leaf_node(
            "bool",
            format!("{key}: false"),
            Some("false".into()),
        )),
        0xc3 => Some(leaf_node(
            "bool",
            format!("{key}: true"),
            Some("true".into()),
        )),
        0xcc => {
            let v = *data.get(*pos)?;
            *pos += 1;
            let s = v.to_string();
            Some(leaf_node("uint", format!("{key}: {s}"), Some(s)))
        }
        0xcd => {
            let v = read_be_u16(data, pos)?;
            let s = v.to_string();
            Some(leaf_node("uint", format!("{key}: {s}"), Some(s)))
        }
        0xce => {
            let v = read_be_u32(data, pos)?;
            let s = v.to_string();
            Some(leaf_node("uint", format!("{key}: {s}"), Some(s)))
        }
        0xcf => {
            let s = data.get(*pos..*pos + 8)?;
            *pos += 8;
            let v = u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            let txt = v.to_string();
            Some(leaf_node("uint", format!("{key}: {txt}"), Some(txt)))
        }
        0xd0 => {
            let v = *data.get(*pos)? as i8;
            *pos += 1;
            let s = v.to_string();
            Some(leaf_node("int", format!("{key}: {s}"), Some(s)))
        }
        0xd1 => {
            let s = data.get(*pos..*pos + 2)?;
            *pos += 2;
            let txt = i16::from_be_bytes([s[0], s[1]]).to_string();
            Some(leaf_node("int", format!("{key}: {txt}"), Some(txt)))
        }
        0xd2 => {
            let s = data.get(*pos..*pos + 4)?;
            *pos += 4;
            let txt = i32::from_be_bytes([s[0], s[1], s[2], s[3]]).to_string();
            Some(leaf_node("int", format!("{key}: {txt}"), Some(txt)))
        }
        0xd3 => {
            let s = data.get(*pos..*pos + 8)?;
            *pos += 8;
            let txt =
                i64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]).to_string();
            Some(leaf_node("int", format!("{key}: {txt}"), Some(txt)))
        }
        0xca => {
            let s = data.get(*pos..*pos + 4)?;
            *pos += 4;
            let txt = format!("{}", f32::from_be_bytes([s[0], s[1], s[2], s[3]]));
            Some(leaf_node("float32", format!("{key}: {txt}"), Some(txt)))
        }
        0xcb => {
            let s = data.get(*pos..*pos + 8)?;
            *pos += 8;
            let txt = format!(
                "{}",
                f64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
            );
            Some(leaf_node("float64", format!("{key}: {txt}"), Some(txt)))
        }
        0xa0..=0xbf | 0xd9 | 0xda | 0xdb => {
            let len = match tag {
                0xa0..=0xbf => usize::from(tag & 0x1f),
                0xd9 => {
                    let v = *data.get(*pos)?;
                    *pos += 1;
                    usize::from(v)
                }
                0xda => read_be_u16(data, pos)?,
                0xdb => read_be_u32(data, pos)?,
                _ => return None,
            };
            let slice = data.get(*pos..pos.checked_add(len)?)?;
            let text = std::str::from_utf8(slice).ok()?;
            *pos += len;
            let preview: String = text.chars().take(120).collect();
            Some(DecodeNode {
                kind: "string".to_string(),
                label: format!("{key}: \"{preview}\""),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(preview),
                value: Some(text.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                children: Vec::new(),
            })
        }
        0xc4..=0xc6 => {
            let len = match tag {
                0xc4 => {
                    let v = *data.get(*pos)?;
                    *pos += 1;
                    usize::from(v)
                }
                0xc5 => read_be_u16(data, pos)?,
                0xc6 => read_be_u32(data, pos)?,
                _ => return None,
            };
            let slice = data.get(*pos..pos.checked_add(len)?)?;
            *pos += len;
            Some(DecodeNode {
                kind: "bin".to_string(),
                label: format!("{key}: <{len} B>"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: truncate_utf8_preview(slice),
                value: truncate_utf8_preview(slice),
                children: Vec::new(),
            })
        }
        0x90..=0x9f | 0xdc | 0xdd => {
            if depth == 0 {
                return None;
            }
            let count = match tag {
                0x90..=0x9f => usize::from(tag & 0x0f),
                0xdc => read_be_u16(data, pos)?,
                0xdd => read_be_u32(data, pos)?,
                _ => return None,
            };
            if count > data.len() {
                return None;
            }
            let mut children = Vec::with_capacity(count.min(64));
            for i in 0..count {
                if *budget == 0 {
                    children.push(truncated_node("..."));
                    break;
                }
                children.push(read_msgpack_item(
                    &format!("[{i}]"),
                    data,
                    pos,
                    depth - 1,
                    budget,
                )?);
            }
            Some(DecodeNode {
                kind: "array".to_string(),
                label: format!("Array ({count})"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(format!("{count} items")),
                value: None,
                children,
            })
        }
        0x80..=0x8f | 0xde | 0xdf => {
            if depth == 0 {
                return None;
            }
            let count = match tag {
                0x80..=0x8f => usize::from(tag & 0x0f),
                0xde => read_be_u16(data, pos)?,
                0xdf => read_be_u32(data, pos)?,
                _ => return None,
            };
            if count.saturating_mul(2) > data.len() {
                return None;
            }
            let mut children = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                if *budget == 0 {
                    children.push(truncated_node("..."));
                    break;
                }
                let k_node = read_msgpack_item("key", data, pos, depth - 1, budget)?;
                let k_label = k_node.value.clone().unwrap_or_else(|| k_node.label.clone());
                children.push(read_msgpack_item(&k_label, data, pos, depth - 1, budget)?);
            }
            Some(DecodeNode {
                kind: "map".to_string(),
                label: format!("Map ({count})"),
                offset: start as u64,
                len: (*pos - start) as u64,
                preview: Some(format!("{count} entries")),
                value: None,
                children,
            })
        }
        _ => None,
    }
}

/// List all fully-qualified message names inside a compiled `FileDescriptorSet` (`.binpb`).
pub fn list_descriptor_messages(descriptor_bytes: &[u8]) -> Result<Vec<String>, String> {
    let pool = DescriptorPool::decode(descriptor_bytes)
        .map_err(|e| format!("failed to decode FileDescriptorSet: {e}"))?;
    let mut names: Vec<String> = pool
        .all_messages()
        .map(|m| m.full_name().to_string())
        .collect();
    names.sort();
    Ok(names)
}

/// Schema-aware Protobuf decoding using a compiled `FileDescriptorSet` (`.binpb`),
/// resolving real field names, enum variant names, nested messages, and map entries
/// purely in Rust via `prost-reflect` (zero `protoc` dependency).
pub fn decode_protobuf_with_descriptor(
    data: &[u8],
    descriptor_bytes: &[u8],
    message_name: &str,
) -> Result<DecodeNode, String> {
    let pool = DescriptorPool::decode(descriptor_bytes)
        .map_err(|e| format!("failed to decode FileDescriptorSet: {e}"))?;
    let desc = pool
        .get_message_by_name(message_name)
        .ok_or_else(|| format!("message '{message_name}' not found in FileDescriptorSet"))?;
    let msg = DynamicMessage::decode(desc, data)
        .map_err(|e| format!("failed to decode protobuf as '{message_name}': {e}"))?;
    let mut budget = crate::MAX_DECODE_NODES;
    Ok(reflect_message_to_node(message_name, &msg, 8, &mut budget))
}

fn reflect_message_to_node(
    key: &str,
    msg: &DynamicMessage,
    depth: usize,
    budget: &mut usize,
) -> DecodeNode {
    let mut children = Vec::new();
    if depth > 0 {
        for (field, val) in msg.fields() {
            if *budget == 0 {
                children.push(truncated_node("..."));
                break;
            }
            *budget = budget.saturating_sub(1);
            children.push(reflect_value_to_node(
                field.name(),
                val,
                field.kind(),
                depth - 1,
                budget,
            ));
        }
    }
    DecodeNode {
        kind: "protobuf_typed".to_string(),
        label: format!("{key} ({} 个字段)", children.len()),
        offset: 0,
        len: msg.encoded_len() as u64,
        preview: Some(format!(
            "{} ({} fields)",
            msg.descriptor().full_name(),
            children.len()
        )),
        value: None,
        children,
    }
}

fn reflect_value_to_node(
    name: &str,
    val: &PbValue,
    kind: prost_reflect::Kind,
    depth: usize,
    budget: &mut usize,
) -> DecodeNode {
    match val {
        PbValue::Bool(b) => leaf_node("bool", format!("{name}: {b}"), Some(b.to_string())),
        PbValue::I32(v) => leaf_node("int32", format!("{name}: {v}"), Some(v.to_string())),
        PbValue::I64(v) => leaf_node("int64", format!("{name}: {v}"), Some(v.to_string())),
        PbValue::U32(v) => leaf_node("uint32", format!("{name}: {v}"), Some(v.to_string())),
        PbValue::U64(v) => leaf_node("uint64", format!("{name}: {v}"), Some(v.to_string())),
        PbValue::F32(v) => leaf_node("float", format!("{name}: {v}"), Some(format!("{v}"))),
        PbValue::F64(v) => leaf_node("double", format!("{name}: {v}"), Some(format!("{v}"))),
        PbValue::String(s) => {
            let preview: String = s.chars().take(120).collect();
            DecodeNode {
                kind: "string".to_string(),
                label: format!("{name}: \"{preview}\""),
                offset: 0,
                len: s.len() as u64,
                preview: Some(preview),
                value: Some(s.chars().take(MAX_DECODE_TEXT_CHARS).collect()),
                children: Vec::new(),
            }
        }
        PbValue::Bytes(b) => DecodeNode {
            kind: "bytes".to_string(),
            label: format!("{name}: <{} B>", b.len()),
            offset: 0,
            len: b.len() as u64,
            preview: truncate_utf8_preview(b),
            value: truncate_utf8_preview(b),
            children: Vec::new(),
        },
        PbValue::EnumNumber(n) => {
            let text = match kind {
                prost_reflect::Kind::Enum(enum_desc) => enum_desc
                    .get_value(*n)
                    .map(|v| format!("{} ({n})", v.name()))
                    .unwrap_or_else(|| n.to_string()),
                _ => n.to_string(),
            };
            leaf_node("enum", format!("{name}: {text}"), Some(text))
        }
        PbValue::Message(m) => reflect_message_to_node(name, m, depth, budget),
        PbValue::List(items) => {
            let mut children = Vec::new();
            if depth > 0 {
                for (i, item) in items.iter().enumerate() {
                    if *budget == 0 {
                        children.push(truncated_node("..."));
                        break;
                    }
                    *budget = budget.saturating_sub(1);
                    children.push(reflect_value_to_node(
                        &format!("[{i}]"),
                        item,
                        kind.clone(),
                        depth - 1,
                        budget,
                    ));
                }
            }
            DecodeNode {
                kind: "repeated".to_string(),
                label: format!("{name} ([{}])", items.len()),
                offset: 0,
                len: 0,
                preview: Some(format!("{} items", items.len())),
                value: None,
                children,
            }
        }
        PbValue::Map(map) => {
            let val_kind = match &kind {
                prost_reflect::Kind::Message(m) => m.map_entry_value_field().kind(),
                other => other.clone(),
            };
            let mut children = Vec::new();
            if depth > 0 {
                for (k, v) in map {
                    if *budget == 0 {
                        children.push(truncated_node("..."));
                        break;
                    }
                    *budget = budget.saturating_sub(1);
                    let k_str = format!("{k:?}");
                    children.push(reflect_value_to_node(
                        &k_str,
                        v,
                        val_kind.clone(),
                        depth - 1,
                        budget,
                    ));
                }
            }
            DecodeNode {
                kind: "map".to_string(),
                label: format!("{name} (map: {})", map.len()),
                offset: 0,
                len: 0,
                preview: Some(format!("{} entries", map.len())),
                value: None,
                children,
            }
        }
    }
}

fn leaf_node(kind: &str, label: String, value: Option<String>) -> DecodeNode {
    DecodeNode {
        kind: kind.to_string(),
        label,
        offset: 0,
        len: 0,
        preview: value.clone(),
        value,
        children: Vec::new(),
    }
}

fn truncated_node(key: &str) -> DecodeNode {
    DecodeNode {
        kind: "truncated".to_string(),
        label: format!("{key} [节点预算已截断]"),
        offset: 0,
        len: 0,
        preview: Some("truncated".to_string()),
        value: None,
        children: Vec::new(),
    }
}

/// Bounded Brotli (`br`, RFC 7932) stream decompression (pure Rust, BSD-3-Clause/MIT).
pub fn decode_brotli_bounded(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    if data.len() < 2 {
        return None;
    }
    let decoder = brotli_decompressor::Decompressor::new(Cursor::new(data), 4096);
    bounded_decompress(decoder, data.len())
}

fn is_printable_utf8_payload(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    if s.is_empty()
        || s.bytes()
            .any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return false;
    }
    let total = s.chars().count();
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    total > 0 && printable * 10 >= total * 9
}

fn has_known_container_magic(bytes: &[u8]) -> bool {
    (bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b) // gzip
        || (bytes.len() >= 2 && bytes[0] == 0x78 && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda)) // zlib
        || is_zstd_frame(bytes)
        || is_lz4_frame(bytes)
        || (bytes.len() >= 8 && &bytes[..8] == b"bplist00")
}

/// Conservative Brotli auto-detection used at the tail of `decode_blob_chain`:
/// since raw Brotli has no magic header, only accept streams that decompress
/// cleanly into a known container magic or printable UTF-8 payload (>= 4 bytes).
pub fn try_decode_brotli_conservative(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    if data.len() < 4 {
        return None;
    }
    let (inflated, truncated) = decode_brotli_bounded(data)?;
    if inflated.len() < 4 {
        return None;
    }
    if has_known_container_magic(&inflated) || is_printable_utf8_payload(&inflated) {
        Some((inflated, truncated))
    } else {
        None
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Detect and decode an even-length ASCII hex payload (>= 16 chars / 8 bytes)
/// when the decoded bytes are printable UTF-8 or a known container format.
pub fn decode_hex_text_bytes(trimmed: &str) -> Option<Vec<u8>> {
    let bytes = trimmed.as_bytes();
    if bytes.len() < 16 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    if !bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    if has_known_container_magic(&out) || is_printable_utf8_payload(&out) {
        Some(out)
    } else {
        None
    }
}

/// Decode URL percent-encoded UTF-8 text when at least one valid `%XX` sequence exists.
pub fn decode_url_percent_text(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::with_capacity(bytes.len());
    let mut decoded_any = false;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            decoded_any = true;
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    if !decoded_any {
        return None;
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded != text {
        Some(decoded)
    } else {
        None
    }
}

/// Decode `\uXXXX` Unicode escape sequences (including UTF-16 surrogate pairs).
pub fn decode_unicode_escape_text(text: &str) -> Option<String> {
    if !text.contains("\\u") {
        return None;
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut out = String::with_capacity(text.len());
    let mut decoded_any = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 5 < bytes.len() && bytes[i + 1] == b'u' {
            let mut unit = 0u16;
            let mut valid = true;
            for j in 0..4 {
                if let Some(n) = hex_nibble(bytes[i + 2 + j]) {
                    unit = (unit << 4) | u16::from(n);
                } else {
                    valid = false;
                    break;
                }
            }
            if valid {
                if (0xD800..=0xDBFF).contains(&unit)
                    && i + 11 < bytes.len()
                    && bytes[i + 6] == b'\\'
                    && bytes[i + 7] == b'u'
                {
                    let mut low = 0u16;
                    let mut low_valid = true;
                    for j in 0..4 {
                        if let Some(n) = hex_nibble(bytes[i + 8 + j]) {
                            low = (low << 4) | u16::from(n);
                        } else {
                            low_valid = false;
                            break;
                        }
                    }
                    if low_valid && (0xDC00..=0xDFFF).contains(&low) {
                        let code =
                            0x10000 + ((u32::from(unit - 0xD800)) << 10) + u32::from(low - 0xDC00);
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            decoded_any = true;
                            i += 12;
                            continue;
                        }
                    }
                } else if let Some(ch) = char::from_u32(u32::from(unit)) {
                    out.push(ch);
                    decoded_any = true;
                    i += 6;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    if decoded_any && out != text {
        Some(out)
    } else {
        None
    }
}
