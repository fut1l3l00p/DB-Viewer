//! Read-only parser for Apple XML and binary (`bplist00`) property lists.
//!
//! Parsed values are converted into [`TreeNode`] for tree views and can be
//! flattened into [`RowData`] rows for table/search display.

use std::io::Cursor;
use std::panic::AssertUnwindSafe;
use std::path::Path;

use futileviewer_service::{CellValue, DecodeNode, RowData, ServiceError, TreeNode};
use plist::Value;

const MAX_HEADER_INSPECT_BYTES: usize = 2048;
const DATA_PREVIEW_BYTES: usize = 16;
/// Maximum characters kept in a decoded string node's full `value` field.
const MAX_DECODE_STRING_CHARS: usize = 4096;
/// Maximum characters kept in a decoded string node's short `preview` field.
const MAX_DECODE_STRING_PREVIEW_CHARS: usize = 120;

/// Sniff whether a byte prefix looks like an Apple XML or binary plist header.
pub fn is_plist_header(header: &[u8]) -> bool {
    if header.starts_with(b"bplist") {
        return true;
    }
    let slice = header.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(header);
    let start = match slice.iter().position(|byte| !byte.is_ascii_whitespace()) {
        Some(index) => index,
        None => return false,
    };
    let trimmed = &slice[start..];
    let inspect_len = trimmed.len().min(MAX_HEADER_INSPECT_BYTES);
    let lowered: Vec<u8> = trimmed[..inspect_len]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();

    let starts_with = |prefix: &[u8]| lowered.starts_with(prefix);
    let contains = |needle: &[u8]| {
        needle.len() <= lowered.len()
            && lowered.windows(needle.len()).any(|window| window == needle)
    };

    if starts_with(b"<plist") {
        return true;
    }
    if starts_with(b"<!doctype plist") && contains(b"<plist") {
        return true;
    }
    starts_with(b"<?xml") && (contains(b"<!doctype plist") || contains(b"<plist"))
}

/// Parse an XML or binary plist file into a [`TreeNode`] tree.
const MAX_PLIST_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub fn parse_plist_file(path: &Path) -> Result<TreeNode, ServiceError> {
    let meta = std::fs::metadata(path).map_err(|error| {
        ServiceError::Io(format!("failed to stat plist {}: {error}", path.display()))
    })?;
    if meta.len() > MAX_PLIST_FILE_BYTES {
        return Err(ServiceError::InvalidArgument(format!(
            "plist 文件大小 ({} B) 超过 {} MiB 解析上限，请使用 Hex 视图查看",
            meta.len(),
            MAX_PLIST_FILE_BYTES / (1024 * 1024)
        )));
    }
    let bytes = std::fs::read(path).map_err(|error| {
        ServiceError::Io(format!("failed to read plist {}: {error}", path.display()))
    })?;

    let parsed =
        std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<TreeNode, plist::Error> {
            let value = Value::from_reader(Cursor::new(bytes.as_slice()))?;
            Ok(value_to_tree(String::new(), &value))
        }));

    match parsed {
        Ok(Ok(node)) => Ok(node),
        Ok(Err(error)) => Err(ServiceError::Corrupt(format!(
            "failed to parse plist {}: {error}",
            path.display()
        ))),
        Err(_) => Err(ServiceError::Corrupt(format!(
            "plist parser panicked while reading {}",
            path.display()
        ))),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn value_to_tree(key: String, value: &Value) -> TreeNode {
    match value {
        Value::Array(items) => TreeNode {
            key,
            value_type: "Array".to_string(),
            display_value: format!("[{} items]", items.len()),
            raw_value: None,
            children: items
                .iter()
                .enumerate()
                .map(|(index, item)| value_to_tree(index.to_string(), item))
                .collect(),
        },
        Value::Dictionary(entries) => TreeNode {
            key,
            value_type: "Dictionary".to_string(),
            display_value: format!("{} entries", entries.len()),
            raw_value: None,
            children: entries
                .iter()
                .map(|(entry_key, entry_value)| value_to_tree(entry_key.clone(), entry_value))
                .collect(),
        },
        Value::Boolean(flag) => {
            let text = if *flag { "true" } else { "false" }.to_string();
            TreeNode {
                key,
                value_type: "Boolean".to_string(),
                display_value: text.clone(),
                raw_value: Some(text),
                children: Vec::new(),
            }
        }
        Value::Data(bytes) => {
            let preview_len = bytes.len().min(DATA_PREVIEW_BYTES);
            let mut preview = encode_hex(&bytes[..preview_len]);
            if bytes.len() > preview_len {
                preview.push_str("...");
            }
            let display = format!("{} bytes: {preview}", bytes.len());
            TreeNode {
                key,
                value_type: "Data".to_string(),
                display_value: display,
                raw_value: Some(preview),
                children: Vec::new(),
            }
        }
        Value::Date(date) => {
            let text = date.to_xml_format();
            TreeNode {
                key,
                value_type: "Date".to_string(),
                display_value: text.clone(),
                raw_value: Some(text),
                children: Vec::new(),
            }
        }
        Value::Real(number) => {
            let text = number.to_string();
            TreeNode {
                key,
                value_type: "Real".to_string(),
                display_value: text.clone(),
                raw_value: Some(text),
                children: Vec::new(),
            }
        }
        Value::Integer(number) => {
            let text = number.to_string();
            TreeNode {
                key,
                value_type: "Integer".to_string(),
                display_value: text.clone(),
                raw_value: Some(text),
                children: Vec::new(),
            }
        }
        Value::String(text) => TreeNode {
            key,
            value_type: "String".to_string(),
            display_value: text.clone(),
            raw_value: Some(text.clone()),
            children: Vec::new(),
        },
        Value::Uid(uid) => {
            let text = uid.get().to_string();
            TreeNode {
                key,
                value_type: "Uid".to_string(),
                display_value: text.clone(),
                raw_value: Some(text),
                children: Vec::new(),
            }
        }
        _ => TreeNode {
            key,
            value_type: "Unknown".to_string(),
            display_value: String::new(),
            raw_value: None,
            children: Vec::new(),
        },
    }
}

/// Flatten a plist tree into `path`, `type`, `value` rows.
///
/// The root row has path `/`; dictionary entries are addressed by key and
/// array entries by numeric index (for example `/items/0`).
pub fn flatten_plist_rows(root: &TreeNode) -> Vec<RowData> {
    let root_path = if root.key.is_empty() {
        "/".to_string()
    } else if root.key.starts_with('/') {
        root.key.clone()
    } else {
        format!("/{}", root.key)
    };
    let mut rows = Vec::new();
    flatten_node(root, root_path, &mut rows);
    rows
}

fn flatten_node(node: &TreeNode, path: String, rows: &mut Vec<RowData>) {
    let rowid = (rows.len() as i64) + 1;
    rows.push(RowData {
        rowid: Some(rowid),
        values: vec![
            CellValue::Text(path.clone()),
            CellValue::Text(node.value_type.clone()),
            CellValue::Text(node.display_value.clone()),
        ],
    });
    for child in &node.children {
        let child_path = if path == "/" {
            format!("/{}", child.key)
        } else {
            format!("{path}/{}", child.key)
        };
        flatten_node(child, child_path, rows);
    }
}

/// Decode raw plist bytes (including `bplist00` and `NSKeyedArchiver` UID graphs)
/// into bounded [`DecodeNode`] trees for Inspector / summary rendering.
pub fn decode_bplist_bytes_to_nodes(bytes: &[u8]) -> Result<Vec<DecodeNode>, ServiceError> {
    if bytes.len() as u64 > MAX_PLIST_FILE_BYTES {
        return Err(ServiceError::InvalidArgument(format!(
            "plist 体积 ({} B) 超过 {} MiB 解码上限",
            bytes.len(),
            MAX_PLIST_FILE_BYTES / (1024 * 1024)
        )));
    }
    let parsed =
        std::panic::catch_unwind(AssertUnwindSafe(|| Value::from_reader(Cursor::new(bytes))));
    let value = match parsed {
        Ok(Ok(v)) => v,
        Ok(Err(err)) => {
            return Err(ServiceError::Corrupt(format!(
                "failed to parse plist bytes: {err}"
            )));
        }
        Err(_) => {
            return Err(ServiceError::Corrupt("plist parser panicked".to_string()));
        }
    };

    const MAX_NODES: usize = 512;
    const MAX_DEPTH: usize = 8;
    let mut budget = MAX_NODES;

    // Detect NSKeyedArchiver ($objects array + $top dictionary) and resolve UIDs safely.
    if let Value::Dictionary(dict) = &value {
        let is_keyed = dict
            .get("$archiver")
            .and_then(Value::as_string)
            .is_some_and(|s| s == "NSKeyedArchiver");
        if is_keyed {
            if let (Some(Value::Array(objects)), Some(Value::Dictionary(top))) =
                (dict.get("$objects"), dict.get("$top"))
            {
                let mut children = Vec::new();
                for (k, v) in top {
                    let mut visiting = Vec::new();
                    children.push(plist_value_to_decode_node(
                        k,
                        v,
                        Some(objects),
                        0,
                        MAX_DEPTH,
                        &mut budget,
                        &mut visiting,
                    ));
                    if budget == 0 {
                        break;
                    }
                }
                return Ok(vec![DecodeNode {
                    kind: "nskeyedarchiver".to_string(),
                    label: format!(
                        "NSKeyedArchiver ({} B, {} objects)",
                        bytes.len(),
                        objects.len()
                    ),
                    offset: 0,
                    len: bytes.len() as u64,
                    preview: Some(format!("{} top entries", top.len())),
                    value: None,
                    children,
                }]);
            }
        }
    }

    let mut visiting = Vec::new();
    let root = plist_value_to_decode_node(
        "root",
        &value,
        None,
        0,
        MAX_DEPTH,
        &mut budget,
        &mut visiting,
    );
    Ok(vec![root])
}

fn capped_decode_string_value(text: &str) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(MAX_DECODE_STRING_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}... (truncated)")
    } else {
        prefix
    }
}

fn resolve_archive_key_label(objects: &[Value], key_value: &Value) -> Option<String> {
    match key_value {
        Value::String(s) => Some(s.clone()),
        Value::Uid(uid) => match objects.get(uid.get() as usize)? {
            Value::String(s) => Some(s.clone()),
            Value::Integer(n) => Some(n.to_string()),
            _ => None,
        },
        _ => None,
    }
}

fn plist_value_to_decode_node(
    label: &str,
    value: &Value,
    objects: Option<&[Value]>,
    depth: usize,
    max_depth: usize,
    budget: &mut usize,
    visiting: &mut Vec<usize>,
) -> DecodeNode {
    if *budget == 0 || depth > max_depth {
        return DecodeNode {
            kind: "truncated".to_string(),
            label: label.to_string(),
            offset: 0,
            len: 0,
            preview: Some("已达展开上限".to_string()),
            value: None,
            children: Vec::new(),
        };
    }
    *budget = budget.saturating_sub(1);

    match value {
        Value::Uid(uid) => {
            if let Some(objs) = objects {
                let idx = uid.get() as usize;
                if idx < objs.len() && !visiting.contains(&idx) {
                    visiting.push(idx);
                    let resolved = plist_value_to_decode_node(
                        label,
                        &objs[idx],
                        objects,
                        depth + 1,
                        max_depth,
                        budget,
                        visiting,
                    );
                    visiting.pop();
                    return resolved;
                }
            }
            let text = format!("CF$UID({})", uid.get());
            DecodeNode {
                kind: "uid".to_string(),
                label: label.to_string(),
                offset: 0,
                len: 0,
                preview: Some(text.clone()),
                value: Some(text),
                children: Vec::new(),
            }
        }
        Value::Dictionary(entries) => {
            if let Some(objs) = objects {
                if let (Some(Value::Array(keys)), Some(Value::Array(values))) =
                    (entries.get("NS.keys"), entries.get("NS.objects"))
                {
                    let pair_count = keys.len().min(values.len());
                    let mut children = Vec::new();
                    for idx in 0..pair_count {
                        if *budget == 0 {
                            break;
                        }
                        let key_label = resolve_archive_key_label(objs, &keys[idx])
                            .unwrap_or_else(|| format!("NS.keys[{idx}]"));
                        children.push(plist_value_to_decode_node(
                            &key_label,
                            &values[idx],
                            Some(objs),
                            depth + 1,
                            max_depth,
                            budget,
                            visiting,
                        ));
                    }
                    return DecodeNode {
                        kind: "dict".to_string(),
                        label: label.to_string(),
                        offset: 0,
                        len: 0,
                        preview: Some(format!("{pair_count} keys")),
                        value: None,
                        children,
                    };
                }
            }
            let mut children = Vec::new();
            for (k, v) in entries {
                if *budget == 0 {
                    break;
                }
                if k == "$class" && objects.is_some() {
                    continue;
                }
                children.push(plist_value_to_decode_node(
                    k,
                    v,
                    objects,
                    depth + 1,
                    max_depth,
                    budget,
                    visiting,
                ));
            }
            DecodeNode {
                kind: "dict".to_string(),
                label: label.to_string(),
                offset: 0,
                len: 0,
                preview: Some(format!("{} keys", entries.len())),
                value: None,
                children,
            }
        }
        Value::Array(items) => {
            let mut children = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                if *budget == 0 {
                    break;
                }
                children.push(plist_value_to_decode_node(
                    &format!("[{idx}]"),
                    item,
                    objects,
                    depth + 1,
                    max_depth,
                    budget,
                    visiting,
                ));
            }
            DecodeNode {
                kind: "array".to_string(),
                label: label.to_string(),
                offset: 0,
                len: 0,
                preview: Some(format!("{} items", items.len())),
                value: None,
                children,
            }
        }
        Value::String(s) => DecodeNode {
            kind: "string".to_string(),
            label: label.to_string(),
            offset: 0,
            len: s.len() as u64,
            preview: Some(s.chars().take(MAX_DECODE_STRING_PREVIEW_CHARS).collect()),
            value: Some(capped_decode_string_value(s)),
            children: Vec::new(),
        },
        Value::Integer(n) => {
            let s = n.to_string();
            DecodeNode {
                kind: "integer".to_string(),
                label: label.to_string(),
                offset: 0,
                len: 8,
                preview: Some(s.clone()),
                value: Some(s),
                children: Vec::new(),
            }
        }
        Value::Real(n) => {
            let s = n.to_string();
            DecodeNode {
                kind: "real".to_string(),
                label: label.to_string(),
                offset: 0,
                len: 8,
                preview: Some(s.clone()),
                value: Some(s),
                children: Vec::new(),
            }
        }
        Value::Boolean(b) => {
            let s = if *b { "true" } else { "false" }.to_string();
            DecodeNode {
                kind: "boolean".to_string(),
                label: label.to_string(),
                offset: 0,
                len: 1,
                preview: Some(s.clone()),
                value: Some(s),
                children: Vec::new(),
            }
        }
        Value::Date(d) => {
            let s = d.to_xml_format();
            DecodeNode {
                kind: "date".to_string(),
                label: label.to_string(),
                offset: 0,
                len: 8,
                preview: Some(s.clone()),
                value: Some(s),
                children: Vec::new(),
            }
        }
        Value::Data(data) => {
            let preview_len = data.len().min(DATA_PREVIEW_BYTES);
            let mut preview = encode_hex(&data[..preview_len]);
            if data.len() > preview_len {
                preview.push_str("...");
            }
            DecodeNode {
                kind: "data".to_string(),
                label: label.to_string(),
                offset: 0,
                len: data.len() as u64,
                preview: Some(format!("{} B: {preview}", data.len())),
                value: Some(preview),
                children: Vec::new(),
            }
        }
        _ => DecodeNode {
            kind: "unknown".to_string(),
            label: label.to_string(),
            offset: 0,
            len: 0,
            preview: None,
            value: None,
            children: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests;
