//! Lightweight built-in parser for JSON, XML, and plain text/log files.
//!
//! - JSON documents are parsed into `TreeNode` for structured tree inspection.
//! - XML and text logs are exposed as line-oriented tabular rows (line_no, text)
//!   so they work seamlessly with paging, filtering, and export.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use forensic_db_model::{FormatParser, ParserCapabilities};
use forensic_db_service::{
    CellValue, DatasetId, DatasetKind, DatasetSchema, DatasetSummary, FieldSchema, RowData,
    ServiceError, SourceId, TreeNode,
};

const MAX_JSON_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TEXT_LINES: usize = 200_000;

pub struct TextFormatParser {
    format_id: &'static str,
}

impl TextFormatParser {
    pub fn new(format_id: &'static str) -> Self {
        Self { format_id }
    }
}

impl FormatParser for TextFormatParser {
    fn format_id(&self) -> &'static str {
        self.format_id
    }

    fn capabilities(&self) -> ParserCapabilities {
        ParserCapabilities {
            supports_tables: true,
            supports_tree: self.format_id == "json",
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

/// Parse a JSON file into a `TreeNode` hierarchy.
pub fn parse_json_tree(path: &Path) -> Result<TreeNode, ServiceError> {
    let mut file = File::open(path)
        .map_err(|e| ServiceError::Io(format!("failed to open JSON file: {e}")))?;
    let len = file
        .metadata()
        .map_err(|e| ServiceError::Io(format!("failed to stat JSON file: {e}")))?
        .len();
    if len > MAX_JSON_BYTES {
        return Err(ServiceError::InvalidArgument(format!(
            "JSON file exceeds 32 MiB tree limit ({len} bytes); use Hex or text search"
        )));
    }
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| ServiceError::Corrupt(format!("invalid UTF-8 JSON: {e}")))?;
    let trimmed = content.trim_start_matches('\u{feff}');
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| ServiceError::Corrupt(format!("invalid JSON syntax: {e}")))?;
    Ok(json_value_to_tree("$", &value))
}

fn json_value_to_tree(key: &str, value: &serde_json::Value) -> TreeNode {
    match value {
        serde_json::Value::Null => TreeNode {
            key: key.to_string(),
            value_type: "null".to_string(),
            display_value: "null".to_string(),
            raw_value: None,
            children: Vec::new(),
        },
        serde_json::Value::Bool(b) => TreeNode {
            key: key.to_string(),
            value_type: "boolean".to_string(),
            display_value: b.to_string(),
            raw_value: Some(b.to_string()),
            children: Vec::new(),
        },
        serde_json::Value::Number(n) => TreeNode {
            key: key.to_string(),
            value_type: if n.is_i64() || n.is_u64() {
                "integer".to_string()
            } else {
                "float".to_string()
            },
            display_value: n.to_string(),
            raw_value: Some(n.to_string()),
            children: Vec::new(),
        },
        serde_json::Value::String(s) => TreeNode {
            key: key.to_string(),
            value_type: "string".to_string(),
            display_value: s.clone(),
            raw_value: Some(s.clone()),
            children: Vec::new(),
        },
        serde_json::Value::Array(items) => TreeNode {
            key: key.to_string(),
            value_type: "array".to_string(),
            display_value: format!("[{} 项]", items.len()),
            raw_value: None,
            children: items
                .iter()
                .enumerate()
                .map(|(i, item)| json_value_to_tree(&format!("[{i}]"), item))
                .collect(),
        },
        serde_json::Value::Object(map) => TreeNode {
            key: key.to_string(),
            value_type: "object".to_string(),
            display_value: format!("{{{} 键}}", map.len()),
            raw_value: None,
            children: map
                .iter()
                .map(|(k, v)| json_value_to_tree(k, v))
                .collect(),
        },
    }
}

/// Flatten a JSON tree into `(path, type, value)` rows for table viewing/filtering/export.
pub fn flatten_json_rows(root: &TreeNode) -> Vec<RowData> {
    let mut rows = Vec::new();
    let mut stack = vec![(String::from("$"), root)];
    let mut rowid = 1i64;
    while let Some((path, node)) = stack.pop() {
        if node.children.is_empty() {
            rows.push(RowData {
                rowid: Some(rowid),
                values: vec![
                    CellValue::Text(path),
                    CellValue::Text(node.value_type.clone()),
                    CellValue::Text(node.display_value.clone()),
                ],
            });
            rowid += 1;
        } else {
            for child in node.children.iter().rev() {
                let next_path = if child.key.starts_with('[') {
                    format!("{path}{}", child.key)
                } else {
                    format!("{path}.{}", child.key)
                };
                stack.push((next_path, child));
            }
        }
    }
    rows
}

/// Read lines from an XML or text/log file into `(line_no, content)` rows.
pub fn read_text_lines(path: &Path) -> Result<Vec<RowData>, ServiceError> {
    let file = File::open(path)
        .map_err(|e| ServiceError::Io(format!("failed to open text file: {e}")))?;
    let reader = BufReader::new(file);
    let mut rows = Vec::new();
    for (idx, line) in reader.lines().take(MAX_TEXT_LINES).enumerate() {
        let text = line.unwrap_or_else(|_| "<invalid utf-8 line>".to_string());
        let line_no = (idx + 1) as i64;
        rows.push(RowData {
            rowid: Some(line_no),
            values: vec![CellValue::Int(line_no), CellValue::Text(text)],
        });
    }
    Ok(rows)
}

pub fn json_dataset_summary(source_id: &SourceId, row_count: u64) -> DatasetSummary {
    DatasetSummary {
        id: DatasetId::new("json:root"),
        source_id: source_id.clone(),
        name: "JSON 文档".to_string(),
        kind: DatasetKind::PlistRoot,
        row_count_estimate: Some(row_count),
    }
}

pub fn json_dataset_schema(source_id: &SourceId) -> DatasetSchema {
    DatasetSchema {
        source_id: source_id.clone(),
        dataset_id: DatasetId::new("json:root"),
        fields: vec![
            FieldSchema {
                name: "path".to_string(),
                declared_type: "TEXT".to_string(),
                storage_affinity: "TEXT".to_string(),
                semantic: None,
                pushdown: false,
            },
            FieldSchema {
                name: "type".to_string(),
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
        ],
        rowid_column: Some("rowid".to_string()),
        primary_key: vec!["path".to_string()],
    }
}

pub fn text_dataset_summary(source_id: &SourceId, name: &str, row_count: u64) -> DatasetSummary {
    DatasetSummary {
        id: DatasetId::new("text:lines"),
        source_id: source_id.clone(),
        name: name.to_string(),
        kind: DatasetKind::Table,
        row_count_estimate: Some(row_count),
    }
}

pub fn text_dataset_schema(source_id: &SourceId) -> DatasetSchema {
    DatasetSchema {
        source_id: source_id.clone(),
        dataset_id: DatasetId::new("text:lines"),
        fields: vec![
            FieldSchema {
                name: "line_no".to_string(),
                declared_type: "INTEGER".to_string(),
                storage_affinity: "INTEGER".to_string(),
                semantic: None,
                pushdown: false,
            },
            FieldSchema {
                name: "content".to_string(),
                declared_type: "TEXT".to_string(),
                storage_affinity: "TEXT".to_string(),
                semantic: None,
                pushdown: false,
            },
        ],
        rowid_column: Some("line_no".to_string()),
        primary_key: vec!["line_no".to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_json_tree_and_flattens() {
        let dir = std::env::temp_dir();
        let path = dir.join("fdbv_test_sample.json");
        let mut f = File::create(&path).unwrap();
        writeln!(f, r#"{{"app":"safari","ts":1700000000,"tags":["a","b"]}}"#).unwrap();
        let tree = parse_json_tree(&path).unwrap();
        assert_eq!(tree.value_type, "object");
        let rows = flatten_json_rows(&tree);
        assert_eq!(rows.len(), 4);
        let _ = std::fs::remove_file(&path);
    }
}
