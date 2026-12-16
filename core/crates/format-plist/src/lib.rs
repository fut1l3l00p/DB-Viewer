//! Read-only parser for Apple XML and binary (`bplist00`) property lists.
//!
//! Parsed values are converted into [`TreeNode`] for tree views and can be
//! flattened into [`RowData`] rows for table/search display.

use std::io::Cursor;
use std::panic::AssertUnwindSafe;
use std::path::Path;

use forensic_db_service::{CellValue, RowData, ServiceError, TreeNode};
use plist::Value;

const MAX_HEADER_INSPECT_BYTES: usize = 2048;
const DATA_PREVIEW_BYTES: usize = 16;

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

#[cfg(test)]
mod tests;
