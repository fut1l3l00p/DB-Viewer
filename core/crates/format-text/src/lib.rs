//! Lightweight built-in parser for JSON, XML, and plain text/log files.
//!
//! - JSON documents are parsed into `TreeNode` for structured tree inspection.
//! - XML and text logs are exposed as line-oriented tabular rows (line_no, text)
//!   so they work seamlessly with paging, filtering, and export.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::OnceLock;
use std::time::Instant;

use futileviewer_model::{FormatParser, ParserCapabilities};
use futileviewer_service::{
    CellValue, DatasetId, DatasetKind, DatasetSchema, DatasetSummary, FieldSchema, LogSearchMatch,
    LogSearchResult, RowData, ServiceError, SourceId, TreeNode,
};
use regex::{Regex, RegexBuilder};

pub mod recycle_bin;
pub use recycle_bin::parse_recycle_bin_i;

const MAX_JSON_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TEXT_LINES: usize = 200_000;
/// Maximum total text bytes retained in memory when loading line rows.
pub const MAX_TEXT_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Maximum bytes retained for any single line while scanning/searching logs.
/// Longer lines are scanned in overlapping chunks so matches past this limit
/// are still found while memory stays bounded regardless of line length.
pub const MAX_LINE_BYTES: usize = 256 * 1024;
const SEARCH_READ_BUFFER_BYTES: usize = 256 * 1024;
const LONG_LINE_CHUNK_BYTES: usize = 256 * 1024;
const LONG_LINE_OVERLAP_BYTES: usize = 4 * 1024;
const CONTEXT_BACKWARD_WINDOW_BYTES: u64 = 128 * 1024;
const CONTEXT_BACKWARD_CHUNK_BYTES: usize = 16 * 1024;
const MAX_SEARCH_RESULTS_CAP: usize = 20_000;
const MAX_LOG_PREVIEW_CHARS: usize = 400;
const MAX_WINDOW_LINES_CAP: usize = 200;
const MAX_WINDOW_PREVIEW_CHARS: usize = 4000;
/// Default line stride between sparse byte-offset checkpoints in [`TextLineIndex`].
pub const TEXT_LINE_INDEX_STRIDE: u64 = 1024;
const TEXT_LINE_INDEX_CHUNK_BYTES: usize = 1024 * 1024;
const TRUNCATED_LINE_MARKER: &str = " ... [已截断，单行超过 256 KiB]";

#[derive(Clone, Copy)]
struct CancelCheck<'a> {
    first: Option<&'a AtomicBool>,
    second: Option<&'a AtomicBool>,
}

impl<'a> CancelCheck<'a> {
    fn one(flag: Option<&'a AtomicBool>) -> Self {
        Self {
            first: flag,
            second: None,
        }
    }

    fn two(first: Option<&'a AtomicBool>, second: Option<&'a AtomicBool>) -> Self {
        Self { first, second }
    }

    fn is_cancelled(self) -> bool {
        self.first
            .is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
            || self
                .second
                .is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
    }
}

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
    let mut file =
        File::open(path).map_err(|e| ServiceError::Io(format!("failed to open JSON file: {e}")))?;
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
            children: map.iter().map(|(k, v)| json_value_to_tree(k, v)).collect(),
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

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max_line_bytes: usize,
    cancel: CancelCheck<'_>,
    path: &Path,
) -> Result<Option<u64>, ServiceError> {
    line.clear();
    let mut consumed_total = 0u64;
    loop {
        if cancel.is_cancelled() {
            return Err(ServiceError::Cancelled(
                "text log operation cancelled".to_string(),
            ));
        }
        let available = reader.fill_buf().map_err(|error| {
            ServiceError::Io(format!(
                "failed to read text file {}: {error}",
                path.display()
            ))
        })?;
        if available.is_empty() {
            if consumed_total == 0 {
                return Ok(None);
            }
            return Ok(Some(consumed_total));
        }
        let newline_pos = available.iter().position(|&byte| byte == b'\n');
        let take = newline_pos.map_or(available.len(), |position| position + 1);
        let remaining_capacity = max_line_bytes.saturating_sub(line.len());
        if remaining_capacity > 0 {
            let copy_len = take.min(remaining_capacity);
            line.extend_from_slice(&available[..copy_len]);
        }
        reader.consume(take);
        consumed_total = consumed_total.saturating_add(take as u64);
        if newline_pos.is_some() {
            return Ok(Some(consumed_total));
        }
    }
}

/// Read lines from an XML or text/log file into `(line_no, content)` rows.
///
/// Memory retention is bounded by [`MAX_TEXT_TOTAL_BYTES`] and the loop
/// honors both cooperative cancellation and an optional wall-clock deadline.
pub fn read_text_lines(
    path: &Path,
    cancel: Option<&AtomicBool>,
    deadline: Option<Instant>,
) -> Result<Vec<RowData>, ServiceError> {
    let cancel = CancelCheck::one(cancel);
    if cancel.is_cancelled() {
        return Err(ServiceError::Cancelled(
            "text log operation cancelled".to_string(),
        ));
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err(ServiceError::Cancelled(
            "text log operation timed out".to_string(),
        ));
    }
    let file =
        File::open(path).map_err(|e| ServiceError::Io(format!("failed to open text file: {e}")))?;
    let mut reader = BufReader::with_capacity(SEARCH_READ_BUFFER_BYTES, file);
    let mut rows = Vec::new();
    let mut buf = Vec::new();
    let mut retained_bytes = 0usize;
    for idx in 0..MAX_TEXT_LINES {
        if cancel.is_cancelled() {
            return Err(ServiceError::Cancelled(
                "text log operation cancelled".to_string(),
            ));
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(ServiceError::Cancelled(
                "text log operation timed out".to_string(),
            ));
        }
        let Some(_bytes_read) =
            read_bounded_line(&mut reader, &mut buf, MAX_LINE_BYTES, cancel, path)?
        else {
            break;
        };
        let text = match std::str::from_utf8(&buf) {
            Ok(valid) => valid.trim_end_matches(['\r', '\n']).to_string(),
            Err(_) => "<invalid utf-8 line>".to_string(),
        };
        if retained_bytes.saturating_add(text.len()) > MAX_TEXT_TOTAL_BYTES {
            break;
        }
        retained_bytes = retained_bytes.saturating_add(text.len());
        let line_no = (idx + 1) as i64;
        rows.push(RowData {
            rowid: Some(line_no),
            values: vec![CellValue::Int(line_no), CellValue::Text(text)],
        });
    }
    Ok(rows)
}

/// Sparse line index for streaming pagination of very large XML / text-log files.
///
/// Checkpoints store the byte offset of line `0`, line `stride`, line `2 * stride`,
/// and so on. A page read seeks directly to the nearest checkpoint and skips at most
/// `stride - 1` lines, giving O(stride + page_size) access with tiny memory usage.
#[derive(Debug, Clone)]
pub struct TextLineIndex {
    pub path: PathBuf,
    pub stride: u64,
    pub checkpoints: Vec<u64>,
    pub total_lines: u64,
    pub count_complete: bool,
    pub file_size: u64,
    pub truncated_lines_seen: u64,
}

/// Build a sparse line index by streaming `path` in 1 MiB chunks.
///
/// A cancellation flag aborts with [`ServiceError::Cancelled`]; a wall-clock
/// deadline stops counting cleanly and returns the partial index with
/// `count_complete = false` so huge logs can still be opened and paged.
pub fn build_text_line_index(
    path: &Path,
    cancel: Option<&AtomicBool>,
    deadline: Option<Instant>,
) -> Result<TextLineIndex, ServiceError> {
    let cancel_check = CancelCheck::one(cancel);
    if cancel_check.is_cancelled() {
        return Err(ServiceError::Cancelled(
            "text log indexing cancelled".to_string(),
        ));
    }
    let file = File::open(path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to open text file {}: {error}",
            path.display()
        ))
    })?;
    let file_size = file
        .metadata()
        .map_err(|error| {
            ServiceError::Io(format!(
                "failed to stat text file {}: {error}",
                path.display()
            ))
        })?
        .len();
    let mut reader = BufReader::with_capacity(SEARCH_READ_BUFFER_BYTES, file);
    let stride = TEXT_LINE_INDEX_STRIDE.max(1);
    let mut checkpoints = vec![0u64];
    let mut newlines = 0u64;
    let mut truncated_lines_seen = 0u64;
    let mut chunk_base = 0u64;
    let mut current_line_len = 0u64;
    let mut last_byte: Option<u8> = None;
    let mut count_complete = true;
    let mut buffer = vec![0u8; TEXT_LINE_INDEX_CHUNK_BYTES];
    loop {
        if cancel_check.is_cancelled() {
            return Err(ServiceError::Cancelled(
                "text log indexing cancelled".to_string(),
            ));
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            count_complete = false;
            break;
        }
        let read = reader.read(&mut buffer).map_err(|error| {
            ServiceError::Io(format!(
                "failed to read text file {} while indexing: {error}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        let mut cursor = 0usize;
        while let Some(rel) = chunk[cursor..].iter().position(|&byte| byte == b'\n') {
            let newline_index = cursor + rel;
            current_line_len = current_line_len.saturating_add((newline_index - cursor) as u64);
            if current_line_len > MAX_LINE_BYTES as u64 {
                truncated_lines_seen = truncated_lines_seen.saturating_add(1);
            }
            newlines = newlines.saturating_add(1);
            if newlines.is_multiple_of(stride) {
                checkpoints.push(chunk_base + newline_index as u64 + 1);
            }
            current_line_len = 0;
            cursor = newline_index + 1;
        }
        if cursor < chunk.len() {
            current_line_len = current_line_len.saturating_add((chunk.len() - cursor) as u64);
        }
        last_byte = chunk.last().copied();
        chunk_base = chunk_base.saturating_add(read as u64);
    }
    let trailing_line = last_byte.is_some_and(|byte| byte != b'\n');
    if trailing_line && current_line_len > MAX_LINE_BYTES as u64 {
        truncated_lines_seen = truncated_lines_seen.saturating_add(1);
    }
    let total_lines = newlines.saturating_add(u64::from(trailing_line));
    Ok(TextLineIndex {
        path: path.to_path_buf(),
        stride,
        checkpoints,
        total_lines,
        count_complete,
        file_size,
        truncated_lines_seen,
    })
}

fn text_line_row(line_no: u64, text: String) -> RowData {
    let line_no_i64 = i64::try_from(line_no).unwrap_or(i64::MAX);
    RowData {
        rowid: Some(line_no_i64),
        values: vec![CellValue::Int(line_no_i64), CellValue::Text(text)],
    }
}

fn decode_page_line_text(buf: &[u8], truncated: bool) -> String {
    let mut text = match std::str::from_utf8(buf) {
        Ok(valid) => valid.trim_end_matches(['\r', '\n']).to_string(),
        Err(_) => "<invalid utf-8 line>".to_string(),
    };
    if truncated {
        text.push_str(TRUNCATED_LINE_MARKER);
    }
    text
}

/// Read one line for streaming pagination, reporting whether content bytes had
/// to be discarded after reaching `max_line_bytes`.
fn read_page_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max_line_bytes: usize,
    cancel: CancelCheck<'_>,
    path: &Path,
) -> Result<Option<(u64, bool)>, ServiceError> {
    line.clear();
    let mut consumed_total = 0u64;
    let mut truncated = false;
    loop {
        if cancel.is_cancelled() {
            return Err(ServiceError::Cancelled(
                "text log operation cancelled".to_string(),
            ));
        }
        let available = reader.fill_buf().map_err(|error| {
            ServiceError::Io(format!(
                "failed to read text file {}: {error}",
                path.display()
            ))
        })?;
        if available.is_empty() {
            if consumed_total == 0 {
                return Ok(None);
            }
            return Ok(Some((consumed_total, truncated)));
        }
        let newline_pos = available.iter().position(|&byte| byte == b'\n');
        let take = newline_pos.map_or(available.len(), |position| position + 1);
        let remaining_capacity = max_line_bytes.saturating_sub(line.len());
        if remaining_capacity > 0 {
            let copy_len = take.min(remaining_capacity);
            line.extend_from_slice(&available[..copy_len]);
            if copy_len < take
                && available[copy_len..take]
                    .iter()
                    .any(|&byte| byte != b'\n' && byte != b'\r')
            {
                truncated = true;
            }
        } else if available[..take]
            .iter()
            .any(|&byte| byte != b'\n' && byte != b'\r')
        {
            truncated = true;
        }
        reader.consume(take);
        consumed_total = consumed_total.saturating_add(take as u64);
        if newline_pos.is_some() {
            return Ok(Some((consumed_total, truncated)));
        }
    }
}

/// Read one page of lines from `index` using direct seek to the nearest sparse
/// checkpoint. Returns `(rows, has_more)` with 1-based `line_no` rows matching
/// [`read_text_lines`] numbering.
pub fn read_text_line_page(
    index: &TextLineIndex,
    start_line_0based: u64,
    limit: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(Vec<RowData>, bool), ServiceError> {
    let cancel_check = CancelCheck::one(cancel);
    if cancel_check.is_cancelled() {
        return Err(ServiceError::Cancelled(
            "text log page read cancelled".to_string(),
        ));
    }
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    if index.count_complete && start_line_0based >= index.total_lines {
        return Ok((Vec::new(), false));
    }
    let stride = index.stride.max(1);
    let checkpoint_slot = usize::try_from(start_line_0based / stride).unwrap_or(usize::MAX);
    let last_slot = index.checkpoints.len().saturating_sub(1);
    let slot = checkpoint_slot.min(last_slot);
    let checkpoint_line = (slot as u64).saturating_mul(stride);
    let offset = index.checkpoints.get(slot).copied().unwrap_or(0);
    let skip_lines = start_line_0based.saturating_sub(checkpoint_line);

    let mut file = File::open(&index.path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to open text file {}: {error}",
            index.path.display()
        ))
    })?;
    let file_len = file
        .metadata()
        .map_err(|error| {
            ServiceError::Io(format!(
                "failed to stat text file {}: {error}",
                index.path.display()
            ))
        })?
        .len();
    if offset >= file_len && file_len > 0 {
        return Ok((Vec::new(), false));
    }
    if file_len == 0 {
        return Ok((Vec::new(), false));
    }
    file.seek(SeekFrom::Start(offset)).map_err(|error| {
        ServiceError::Io(format!(
            "failed to seek text file {} to byte {offset}: {error}",
            index.path.display()
        ))
    })?;
    let mut reader = BufReader::with_capacity(SEARCH_READ_BUFFER_BYTES, file);
    let mut buf = Vec::new();
    for _ in 0..skip_lines {
        if read_page_line(
            &mut reader,
            &mut buf,
            MAX_LINE_BYTES,
            cancel_check,
            &index.path,
        )?
        .is_none()
        {
            return Ok((Vec::new(), false));
        }
    }
    let mut rows = Vec::with_capacity(limit.min(1024));
    for line_offset in 0..limit {
        let Some((_consumed, truncated)) = read_page_line(
            &mut reader,
            &mut buf,
            MAX_LINE_BYTES,
            cancel_check,
            &index.path,
        )?
        else {
            break;
        };
        let text = decode_page_line_text(&buf, truncated);
        let line_no = start_line_0based
            .saturating_add(line_offset as u64)
            .saturating_add(1);
        rows.push(text_line_row(line_no, text));
    }
    let has_more = !reader
        .fill_buf()
        .map_err(|error| {
            ServiceError::Io(format!(
                "failed to read text file {}: {error}",
                index.path.display()
            ))
        })?
        .is_empty();
    Ok((rows, has_more))
}

/// Stream every line of `index.path` from the beginning, invoking `on_row` with
/// `(line_no_1based, row)`. Return `Ok(false)` from `on_row` to stop scanning early.
pub fn scan_text_lines_streaming<F>(
    index: &TextLineIndex,
    cancel: Option<&AtomicBool>,
    mut on_row: F,
) -> Result<(), ServiceError>
where
    F: FnMut(u64, RowData) -> Result<bool, ServiceError>,
{
    let cancel_check = CancelCheck::one(cancel);
    if cancel_check.is_cancelled() {
        return Err(ServiceError::Cancelled(
            "text log scan cancelled".to_string(),
        ));
    }
    let file = File::open(&index.path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to open text file {}: {error}",
            index.path.display()
        ))
    })?;
    let mut reader = BufReader::with_capacity(SEARCH_READ_BUFFER_BYTES, file);
    let mut buf = Vec::new();
    let mut line_no = 0u64;
    loop {
        if cancel_check.is_cancelled() {
            return Err(ServiceError::Cancelled(
                "text log scan cancelled".to_string(),
            ));
        }
        let Some((_consumed, truncated)) = read_page_line(
            &mut reader,
            &mut buf,
            MAX_LINE_BYTES,
            cancel_check,
            &index.path,
        )?
        else {
            break;
        };
        line_no = line_no.saturating_add(1);
        let row = text_line_row(line_no, decode_page_line_text(&buf, truncated));
        if !on_row(line_no, row)? {
            break;
        }
    }
    Ok(())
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

fn ansi_regex() -> Option<&'static Regex> {
    static ANSI_RE: OnceLock<Option<Regex>> = OnceLock::new();
    ANSI_RE
        .get_or_init(|| {
            Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").ok()
        })
        .as_ref()
}

/// Strip CSI (`ESC [` ...) and OSC (`ESC ]` ... BEL/ST) ANSI escape sequences.
pub fn strip_ansi_escapes(s: &str) -> String {
    if !s.contains('\x1b') {
        return s.to_string();
    }
    match ansi_regex() {
        Some(regex) => regex.replace_all(s, "").into_owned(),
        None => s.to_string(),
    }
}

fn take_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((index, _)) => &s[..index],
        None => s,
    }
}

fn line_preview(raw: &[u8], strip_ansi: bool, max_chars: usize) -> String {
    let lossy = String::from_utf8_lossy(raw);
    let without_eol = lossy.trim_end_matches(['\r', '\n']);
    let cleaned = if strip_ansi {
        strip_ansi_escapes(without_eol)
    } else {
        without_eol.to_string()
    };
    take_chars(cleaned.trim_end_matches(['\r', '\n']), max_chars).to_string()
}

fn preview_around_match(cleaned: &str, match_start: usize, max_chars: usize) -> String {
    let max_start = match_start.min(cleaned.len());
    let prefix_chars = 64usize.min(max_chars);
    let start = cleaned[..max_start]
        .char_indices()
        .rev()
        .take(prefix_chars)
        .last()
        .map(|(index, _)| index)
        .unwrap_or(0);
    take_chars(&cleaned[start..], max_chars).to_string()
}

#[allow(clippy::too_many_arguments)]
fn read_log_line_streaming<R: BufRead>(
    reader: &mut R,
    head: &mut Vec<u8>,
    max_head_bytes: usize,
    cancel: CancelCheck<'_>,
    path: &Path,
    mut on_overflow_chunk: impl FnMut(&[u8]),
) -> Result<Option<(u64, bool)>, ServiceError> {
    head.clear();
    let mut consumed_total = 0u64;
    let mut overflowed = false;
    let mut tail: Vec<u8> = Vec::new();
    loop {
        if cancel.is_cancelled() {
            return Err(ServiceError::Cancelled(
                "text log operation cancelled".to_string(),
            ));
        }
        let available = reader.fill_buf().map_err(|error| {
            ServiceError::Io(format!(
                "failed to read text file {}: {error}",
                path.display()
            ))
        })?;
        if available.is_empty() {
            if consumed_total == 0 {
                return Ok(None);
            }
            if overflowed && !tail.is_empty() {
                on_overflow_chunk(&tail);
            }
            return Ok(Some((consumed_total, overflowed)));
        }
        let newline_pos = available.iter().position(|&byte| byte == b'\n');
        let take = newline_pos.map_or(available.len(), |position| position + 1);
        let mut slice = &available[..take];
        let head_room = max_head_bytes.saturating_sub(head.len());
        if head_room > 0 {
            let copy_len = slice.len().min(head_room);
            head.extend_from_slice(&slice[..copy_len]);
            slice = &slice[copy_len..];
        }
        if !slice.is_empty() {
            let has_content =
                newline_pos.is_none() || slice.iter().any(|&byte| byte != b'\n' && byte != b'\r');
            if has_content {
                if !overflowed {
                    overflowed = true;
                    let overlap = LONG_LINE_OVERLAP_BYTES.min(head.len());
                    tail.extend_from_slice(&head[head.len() - overlap..]);
                }
                tail.extend_from_slice(slice);
                while tail.len() >= LONG_LINE_CHUNK_BYTES {
                    on_overflow_chunk(&tail[..LONG_LINE_CHUNK_BYTES]);
                    tail.drain(..LONG_LINE_CHUNK_BYTES - LONG_LINE_OVERLAP_BYTES);
                }
            }
        }
        reader.consume(take);
        consumed_total = consumed_total.saturating_add(take as u64);
        if newline_pos.is_some() {
            if overflowed && !tail.is_empty() {
                on_overflow_chunk(&tail);
            }
            return Ok(Some((consumed_total, overflowed)));
        }
    }
}

/// Stream a text/log file line-by-line and report matching lines without
/// loading the whole file into memory. `total_matches` counts all matching
/// lines in the file even after `matches` stops collecting at `max_results`.
pub fn search_text_log(
    path: &Path,
    query: &str,
    is_regex: bool,
    ignore_case: bool,
    strip_ansi: bool,
    max_results: usize,
    cancel: Option<&AtomicBool>,
) -> Result<LogSearchResult, ServiceError> {
    search_text_log_with_cancels(
        path,
        query,
        is_regex,
        ignore_case,
        strip_ansi,
        max_results,
        cancel,
        None,
    )
}

/// Same as [`search_text_log`] but observes a second independent cancel flag
/// (for example a caller-provided cancel flag combined with source-close cancel).
#[allow(clippy::too_many_arguments)]
pub fn search_text_log_with_cancels(
    path: &Path,
    query: &str,
    is_regex: bool,
    ignore_case: bool,
    strip_ansi: bool,
    max_results: usize,
    cancel: Option<&AtomicBool>,
    extra_cancel: Option<&AtomicBool>,
) -> Result<LogSearchResult, ServiceError> {
    let cancel = CancelCheck::two(cancel, extra_cancel);
    if query.is_empty() {
        return Err(ServiceError::InvalidArgument(
            "search query must not be empty".to_string(),
        ));
    }
    if cancel.is_cancelled() {
        return Err(ServiceError::Cancelled(
            "text log search cancelled".to_string(),
        ));
    }
    let pattern = if is_regex {
        query.to_string()
    } else {
        regex::escape(query)
    };
    let regex = RegexBuilder::new(&pattern)
        .case_insensitive(ignore_case)
        .build()
        .map_err(|error| ServiceError::InvalidArgument(format!("invalid search regex: {error}")))?;
    let max_results = max_results.clamp(1, MAX_SEARCH_RESULTS_CAP);
    let file = File::open(path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to open text file {}: {error}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::with_capacity(SEARCH_READ_BUFFER_BYTES, file);
    let mut buf = Vec::new();
    let mut line_start = 0u64;
    let mut line_no = 0u64;
    let mut total_matches = 0u64;
    let mut truncated = false;
    let mut truncated_lines = 0u64;
    let mut matches = Vec::new();
    loop {
        let mut tail_match: Option<String> = None;
        let line_result = read_log_line_streaming(
            &mut reader,
            &mut buf,
            MAX_LINE_BYTES,
            cancel,
            path,
            |chunk| {
                if tail_match.is_some() {
                    return;
                }
                let lossy = String::from_utf8_lossy(chunk);
                let without_eol = lossy.trim_end_matches(['\r', '\n']);
                let cleaned = if strip_ansi {
                    strip_ansi_escapes(without_eol)
                } else {
                    without_eol.to_string()
                };
                if let Some(found) = regex.find(&cleaned) {
                    tail_match = Some(preview_around_match(
                        &cleaned,
                        found.start(),
                        MAX_LOG_PREVIEW_CHARS,
                    ));
                }
            },
        )?;
        let Some((bytes_read, was_truncated)) = line_result else {
            break;
        };
        line_no = line_no.saturating_add(1);
        let current_offset = line_start;
        line_start = line_start.saturating_add(bytes_read);
        if was_truncated {
            truncated_lines = truncated_lines.saturating_add(1);
        }

        let lossy = String::from_utf8_lossy(&buf);
        let without_eol = lossy.trim_end_matches(['\r', '\n']);
        let cleaned = if strip_ansi {
            strip_ansi_escapes(without_eol)
        } else {
            without_eol.to_string()
        };
        let head_match = regex
            .find(&cleaned)
            .map(|found| preview_around_match(&cleaned, found.start(), MAX_LOG_PREVIEW_CHARS));
        if let Some(preview) = head_match.or(tail_match) {
            total_matches = total_matches.saturating_add(1);
            if matches.len() < max_results {
                matches.push(LogSearchMatch {
                    line_no,
                    byte_offset: current_offset,
                    preview,
                });
            } else {
                truncated = true;
            }
        }
    }
    Ok(LogSearchResult {
        total_matches,
        lines_scanned: line_no,
        truncated,
        truncated_lines,
        matches,
    })
}

/// Read up to `max_lines` lines starting at `byte_offset` for context display.
pub fn read_text_window(
    path: &Path,
    byte_offset: u64,
    line_no_hint: u64,
    max_lines: usize,
    strip_ansi: bool,
) -> Result<Vec<LogSearchMatch>, ServiceError> {
    read_text_window_with_cancel(path, byte_offset, line_no_hint, max_lines, strip_ansi, None)
}

/// Bounded context-window reader with optional cooperative cancellation.
pub fn read_text_window_with_cancel(
    path: &Path,
    byte_offset: u64,
    line_no_hint: u64,
    max_lines: usize,
    strip_ansi: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<LogSearchMatch>, ServiceError> {
    read_text_window_from_offset(
        path,
        byte_offset,
        line_no_hint,
        max_lines,
        strip_ansi,
        CancelCheck::one(cancel),
    )
}

fn read_text_window_from_offset(
    path: &Path,
    byte_offset: u64,
    line_no_hint: u64,
    max_lines: usize,
    strip_ansi: bool,
    cancel: CancelCheck<'_>,
) -> Result<Vec<LogSearchMatch>, ServiceError> {
    let max_lines = max_lines.clamp(1, MAX_WINDOW_LINES_CAP);
    if cancel.is_cancelled() {
        return Err(ServiceError::Cancelled(
            "text log window read cancelled".to_string(),
        ));
    }
    let mut file = File::open(path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to open text file {}: {error}",
            path.display()
        ))
    })?;
    file.seek(SeekFrom::Start(byte_offset)).map_err(|error| {
        ServiceError::Io(format!(
            "failed to seek text file {} to byte {byte_offset}: {error}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::with_capacity(SEARCH_READ_BUFFER_BYTES, file);
    let mut buf = Vec::new();
    let mut current_offset = byte_offset;
    let mut line_no = line_no_hint.max(1);
    let mut matches = Vec::with_capacity(max_lines);
    for _ in 0..max_lines {
        let Some(bytes_read) =
            read_bounded_line(&mut reader, &mut buf, MAX_LINE_BYTES, cancel, path)?
        else {
            break;
        };
        matches.push(LogSearchMatch {
            line_no,
            byte_offset: current_offset,
            preview: line_preview(&buf, strip_ansi, MAX_WINDOW_PREVIEW_CHARS),
        });
        current_offset = current_offset.saturating_add(bytes_read);
        line_no = line_no.saturating_add(1);
    }
    Ok(matches)
}

/// Read a true line-context window containing `before_lines` lines before the
/// line at `byte_offset`, the target line itself, and `after_lines` after it.
///
/// When `line_no_hint` is known, preceding line starts are located by scanning
/// backward from `byte_offset` in a bounded 128 KiB window instead of rescanning
/// the whole file from offset 0.
#[allow(clippy::too_many_arguments)]
pub fn read_text_window_context(
    path: &Path,
    byte_offset: u64,
    line_no_hint: u64,
    before_lines: u32,
    after_lines: u32,
    strip_ansi: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<LogSearchMatch>, ServiceError> {
    let cancel = CancelCheck::one(cancel);
    if cancel.is_cancelled() {
        return Err(ServiceError::Cancelled(
            "text log window read cancelled".to_string(),
        ));
    }
    let before_lines = (before_lines as usize).min(MAX_WINDOW_LINES_CAP);
    let after_lines = (after_lines as usize).min(MAX_WINDOW_LINES_CAP);
    let mut file = File::open(path).map_err(|error| {
        ServiceError::Io(format!(
            "failed to open text file {}: {error}",
            path.display()
        ))
    })?;
    let file_len = file
        .metadata()
        .map_err(|error| {
            ServiceError::Io(format!(
                "failed to stat text file {}: {error}",
                path.display()
            ))
        })?
        .len();
    let target_offset = byte_offset.min(file_len);
    let needed_newlines = before_lines.saturating_add(1);
    let mut newlines_desc: Vec<u64> = Vec::new();
    let mut scan_end = target_offset;
    let mut scanned_total = 0u64;
    let mut reached_start = target_offset == 0;
    while scan_end > 0 && scanned_total < CONTEXT_BACKWARD_WINDOW_BYTES {
        if cancel.is_cancelled() {
            return Err(ServiceError::Cancelled(
                "text log window read cancelled".to_string(),
            ));
        }
        let remaining_window = CONTEXT_BACKWARD_WINDOW_BYTES.saturating_sub(scanned_total);
        let take = (CONTEXT_BACKWARD_CHUNK_BYTES as u64)
            .min(scan_end)
            .min(remaining_window);
        if take == 0 {
            break;
        }
        let chunk_start = scan_end - take;
        let mut chunk = vec![0u8; usize::try_from(take).unwrap_or(0)];
        file.seek(SeekFrom::Start(chunk_start)).map_err(|error| {
            ServiceError::Io(format!(
                "failed to seek text file {} to byte {chunk_start}: {error}",
                path.display()
            ))
        })?;
        file.read_exact(&mut chunk).map_err(|error| {
            ServiceError::Io(format!(
                "failed to read text file {} backward window: {error}",
                path.display()
            ))
        })?;
        for (index, &byte) in chunk.iter().enumerate().rev() {
            if byte == b'\n' {
                newlines_desc.push(chunk_start + index as u64);
            }
        }
        scanned_total = scanned_total.saturating_add(take);
        scan_end = chunk_start;
        if scan_end == 0 {
            reached_start = true;
        }
        if newlines_desc.len() >= needed_newlines {
            break;
        }
    }

    let (include_before, start_offset) = if newlines_desc.is_empty() {
        (0usize, if reached_start { 0 } else { scan_end })
    } else {
        let current_start = newlines_desc[0].saturating_add(1);
        let mut preceding_starts: Vec<u64> = Vec::new();
        for &newline in newlines_desc.iter().skip(1) {
            if preceding_starts.len() >= before_lines {
                break;
            }
            preceding_starts.push(newline.saturating_add(1));
        }
        if preceding_starts.len() < before_lines && reached_start && current_start > 0 {
            preceding_starts.push(0);
        }
        let include_before = preceding_starts.len().min(before_lines);
        let start_offset = if include_before == 0 {
            current_start
        } else {
            preceding_starts[include_before - 1]
        };
        (include_before, start_offset)
    };
    let total_lines = include_before.saturating_add(1).saturating_add(after_lines);
    let current_line_no = line_no_hint.max(1);
    let start_line_no = current_line_no.saturating_sub(include_before as u64).max(1);
    file.seek(SeekFrom::Start(start_offset)).map_err(|error| {
        ServiceError::Io(format!(
            "failed to seek text file {} to byte {start_offset}: {error}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::with_capacity(SEARCH_READ_BUFFER_BYTES, file);
    let mut buf = Vec::new();
    let mut current_offset = start_offset;
    let mut line_no = start_line_no;
    let mut matches = Vec::with_capacity(total_lines);
    for _ in 0..total_lines {
        let Some(bytes_read) =
            read_bounded_line(&mut reader, &mut buf, MAX_LINE_BYTES, cancel, path)?
        else {
            break;
        };
        matches.push(LogSearchMatch {
            line_no,
            byte_offset: current_offset,
            preview: line_preview(&buf, strip_ansi, MAX_WINDOW_PREVIEW_CHARS),
        });
        current_offset = current_offset.saturating_add(bytes_read);
        line_no = line_no.saturating_add(1);
    }
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn unique_temp_path(tag: &str) -> std::path::PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "futileviewer_text_{tag}_{}_{id}.log",
            std::process::id()
        ))
    }

    #[test]
    fn parses_json_tree_and_flattens() {
        let dir = std::env::temp_dir();
        let path = dir.join("futileviewer_test_sample.json");
        let mut f = File::create(&path).unwrap();
        writeln!(f, r#"{{"app":"safari","ts":1700000000,"tags":["a","b"]}}"#).unwrap();
        let tree = parse_json_tree(&path).unwrap();
        assert_eq!(tree.value_type, "object");
        let rows = flatten_json_rows(&tree);
        assert_eq!(rows.len(), 4);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn strips_csi_and_osc_ansi_sequences() {
        let input = "\x1b[31mERROR\x1b[0m plain \x1b]0;window title\x07done\x1b[1;32m!\x1b[m";
        assert_eq!(strip_ansi_escapes(input), "ERROR plain done!");
        assert_eq!(strip_ansi_escapes("no escapes"), "no escapes");
    }

    #[test]
    fn searches_text_log_literal_regex_case_and_truncation() {
        let path = unique_temp_path("search");
        let content = concat!(
            "alpha one\n",
            "\x1b[32mNeedle\x1b[0m here\n",
            "needle two\n",
            "other line\n",
            "needle three\n",
        );
        std::fs::write(&path, content).unwrap();

        // Literal + ignore_case + strip_ansi, truncated at 1 result but total counted.
        let result = search_text_log(&path, "needle", false, true, true, 1, None).unwrap();
        assert_eq!(result.lines_scanned, 5);
        assert_eq!(result.total_matches, 3);
        assert!(result.truncated);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].line_no, 2);
        assert_eq!(result.matches[0].byte_offset, "alpha one\n".len() as u64);
        assert_eq!(result.matches[0].preview, "Needle here");

        // Case-sensitive literal only matches lowercase lines.
        let result = search_text_log(&path, "Needle", false, false, false, 10, None).unwrap();
        assert_eq!(result.total_matches, 1);
        assert!(!result.truncated);
        assert_eq!(result.matches[0].line_no, 2);

        // Regex matching.
        let result = search_text_log(&path, r"needle\s+t\w+", true, true, true, 10, None).unwrap();
        assert_eq!(result.total_matches, 2);
        assert_eq!(
            result.matches.iter().map(|m| m.line_no).collect::<Vec<_>>(),
            vec![3, 5]
        );

        // Invalid UTF-8 bytes are handled lossily without panicking.
        let binary_path = unique_temp_path("invalid_utf8");
        std::fs::write(&binary_path, b"prefix needle \xff\xfe end\n").unwrap();
        let result =
            search_text_log(&binary_path, "needle", false, false, false, 10, None).unwrap();
        assert_eq!(result.total_matches, 1);
        assert!(result.matches[0].preview.contains("needle"));

        // Validation errors.
        assert!(matches!(
            search_text_log(&path, "", false, false, false, 10, None),
            Err(ServiceError::InvalidArgument(_))
        ));
        assert!(matches!(
            search_text_log(&path, "(", true, false, false, 10, None),
            Err(ServiceError::InvalidArgument(_))
        ));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&binary_path);
    }

    #[test]
    fn reads_text_window_with_exact_offsets_and_ansi_stripping() {
        let path = unique_temp_path("window");
        let content = concat!(
            "line one\n",
            "\x1b[31mline two\x1b[0m\n",
            "line three\n",
            "line four\n",
        );
        std::fs::write(&path, content).unwrap();

        let offset = content.find("line two").unwrap() - 5; // start of ANSI prefix on line 2
        let line2_offset = content[..offset].rfind('\n').map(|p| p + 1).unwrap_or(0);
        let window = read_text_window(&path, line2_offset as u64, 2, 2, true).unwrap();
        assert_eq!(window.len(), 2);
        assert_eq!(window[0].line_no, 2);
        assert_eq!(window[0].byte_offset, line2_offset as u64);
        assert_eq!(window[0].preview, "line two");
        assert_eq!(window[1].line_no, 3);
        assert_eq!(
            window[1].byte_offset,
            content.find("line three").unwrap() as u64
        );
        assert_eq!(window[1].preview, "line three");

        // Reading at EOF yields no rows; max_lines is clamped safely.
        let eof = content.len() as u64;
        assert!(read_text_window(&path, eof, 5, 1000, false)
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bounded_line_reader_handles_4mib_line_and_finds_next_match() {
        let path = unique_temp_path("bounded_4mib");
        let mut content = Vec::with_capacity(4 * 1024 * 1024 + 64);
        content.extend(std::iter::repeat_n(b'A', 4 * 1024 * 1024));
        content.extend_from_slice(b"\nnormal line with NEEDLE_AFTER_GIANT\n");
        std::fs::write(&path, &content).unwrap();

        let result = search_text_log(&path, "NEEDLE_AFTER_GIANT", false, false, false, 10, None)
            .expect("bounded search must succeed");
        assert_eq!(result.lines_scanned, 2);
        assert_eq!(result.total_matches, 1);
        assert_eq!(result.matches.len(), 1);
        let hit = &result.matches[0];
        assert_eq!(hit.line_no, 2);
        assert_eq!(hit.byte_offset, (4 * 1024 * 1024 + 1) as u64);
        assert!(hit.preview.contains("NEEDLE_AFTER_GIANT"));
        assert!(hit.preview.len() <= MAX_WINDOW_PREVIEW_CHARS * 4);

        let window = read_text_window_with_cancel(&path, 0, 1, 2, false, None)
            .expect("bounded window must succeed");
        assert_eq!(window.len(), 2);
        assert!(
            window[0].preview.chars().count() <= MAX_WINDOW_PREVIEW_CHARS,
            "window preview must be character-bounded"
        );
        assert_eq!(window[1].line_no, 2);
        assert_eq!(
            window[1].byte_offset,
            (4 * 1024 * 1024 + 1) as u64,
            "byte offsets after a truncated giant line must remain exact"
        );
        assert!(window[1].preview.contains("NEEDLE_AFTER_GIANT"));

        // A giant line at EOF with no trailing newline must also stay bounded.
        let eof_path = unique_temp_path("bounded_eof");
        std::fs::write(&eof_path, vec![b'Z'; 4 * 1024 * 1024]).unwrap();
        let eof_result = search_text_log(&eof_path, "ZZZ", false, false, false, 10, None)
            .expect("giant unterminated line must not OOM");
        assert_eq!(eof_result.lines_scanned, 1);
        assert!(eof_result.matches[0].preview.chars().count() <= MAX_LOG_PREVIEW_CHARS);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&eof_path);
    }

    #[test]
    fn searches_needle_deep_inside_oversized_line_with_overlap_chunks() {
        let path = unique_temp_path("deep_long_line");
        let mut content = Vec::with_capacity(600_000 + 1000 + 64);
        content.extend(std::iter::repeat_n(b'A', 600_000));
        content.extend_from_slice(b"NEEDLE_DEEP");
        content.extend(std::iter::repeat_n(b'B', 1000));
        content.push(b'\n');
        content.extend_from_slice(b"second line with NEEDLE_DEEP too\n");
        std::fs::write(&path, &content).unwrap();

        let result = search_text_log(&path, "NEEDLE_DEEP", false, false, false, 10, None)
            .expect("oversized line search must succeed");
        assert_eq!(result.lines_scanned, 2);
        assert_eq!(result.total_matches, 2);
        assert!(
            result.truncated_lines >= 1,
            "expected truncated_lines >= 1, got {}",
            result.truncated_lines
        );
        let hit = result
            .matches
            .iter()
            .find(|m| m.line_no == 1)
            .expect("deep needle on oversized line must be found");
        assert_eq!(hit.byte_offset, 0);
        assert!(hit.preview.contains("NEEDLE_DEEP"));

        // A needle that straddles the 256 KiB chunk boundary must still be found.
        let boundary_path = unique_temp_path("boundary_match");
        let mut boundary = Vec::with_capacity(300_000);
        boundary.extend(std::iter::repeat_n(b'C', LONG_LINE_CHUNK_BYTES - 5));
        boundary.extend_from_slice(b"BOUNDARY_NEEDLE");
        boundary.extend(std::iter::repeat_n(b'D', 2048));
        boundary.push(b'\n');
        std::fs::write(&boundary_path, &boundary).unwrap();
        let boundary_result = search_text_log(
            &boundary_path,
            "BOUNDARY_NEEDLE",
            false,
            false,
            false,
            10,
            None,
        )
        .expect("boundary search must succeed");
        assert!(
            boundary_result
                .matches
                .iter()
                .any(|m| m.line_no == 1 && m.preview.contains("BOUNDARY_NEEDLE")),
            "match across chunk boundary must be found: {:?}",
            boundary_result.matches
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&boundary_path);
    }

    #[test]
    fn reads_text_window_context_with_bounded_backward_scan() {
        let path = unique_temp_path("context");
        let content = "line 1\nline 2\nline 3\nline 4\nline 5\n";
        std::fs::write(&path, content).unwrap();
        let line4_offset = content.find("line 4").unwrap() as u64;
        let context = read_text_window_context(&path, line4_offset, 4, 2, 1, false, None).unwrap();
        let line_nos: Vec<u64> = context.iter().map(|m| m.line_no).collect();
        assert_eq!(line_nos, vec![2, 3, 4, 5]);
        let previews: Vec<&str> = context.iter().map(|m| m.preview.as_str()).collect();
        assert_eq!(previews, vec!["line 2", "line 3", "line 4", "line 5"]);
        assert_eq!(context[0].byte_offset, 7);
        assert_eq!(context[2].byte_offset, line4_offset);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pre_cancelled_search_and_window_abort_promptly() {
        let path = unique_temp_path("pre_cancelled");
        let mut content = Vec::with_capacity(2 * 1024 * 1024 + 64);
        content.extend(std::iter::repeat_n(b'x', 2 * 1024 * 1024));
        content.extend_from_slice(b"\nneedle line\n");
        std::fs::write(&path, &content).unwrap();

        let cancel = AtomicBool::new(true);
        let started = Instant::now();
        let search = search_text_log(&path, "needle", false, false, false, 10, Some(&cancel));
        let elapsed = started.elapsed();
        assert!(matches!(search, Err(ServiceError::Cancelled(_))));
        assert!(
            elapsed < Duration::from_millis(500),
            "pre-cancelled search must return promptly, took {elapsed:?}"
        );

        let window_cancel = AtomicBool::new(true);
        let window = read_text_window_with_cancel(&path, 0, 1, 5, false, Some(&window_cancel));
        assert!(matches!(window, Err(ServiceError::Cancelled(_))));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn text_line_index_edge_line_counts_match_read_text_lines() {
        let cases: [(&[u8], u64); 5] = [
            (b"", 0),
            (b"a", 1),
            (b"a\n", 1),
            (b"a\nb", 2),
            (b"a\n\n", 2),
        ];
        for (idx, (bytes, expected_lines)) in cases.into_iter().enumerate() {
            let path = unique_temp_path(&format!("index_edge_{idx}"));
            std::fs::write(&path, bytes).unwrap();
            let index = build_text_line_index(&path, None, None).unwrap();
            assert_eq!(
                index.total_lines,
                expected_lines,
                "unexpected line count for {:?}",
                String::from_utf8_lossy(bytes)
            );
            assert!(index.count_complete);
            assert_eq!(index.file_size, bytes.len() as u64);
            assert_eq!(index.checkpoints.first().copied(), Some(0));
            if expected_lines == 0 {
                let (rows, has_more) = read_text_line_page(&index, 0, 10, None).unwrap();
                assert!(rows.is_empty());
                assert!(!has_more);
            }
            let legacy_rows = read_text_lines(&path, None, None).unwrap();
            assert_eq!(legacy_rows.len() as u64, expected_lines);
            let (mut paged, _) = read_text_line_page(&index, 0, 100, None).unwrap();
            if expected_lines > 0 {
                assert_eq!(paged.len() as u64, expected_lines);
                // Compare row contents with legacy loader for files under 32 MiB.
                assert_eq!(paged, legacy_rows);
                let last_start = expected_lines - 1;
                let (last_rows, more) = read_text_line_page(&index, last_start, 5, None).unwrap();
                assert_eq!(last_rows.len(), 1);
                assert!(!more);
                assert_eq!(last_rows[0].rowid, Some(expected_lines as i64));
            }
            paged.clear();
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn text_line_index_paginates_large_34mib_file_exactly() {
        let path = unique_temp_path("n04_large");
        let line_count: u64 = 140_000;
        let content_width = 250usize;
        let total_size = line_count * (content_width as u64 + 1);
        assert!(total_size > 32 * 1024 * 1024);
        {
            let file = File::create(&path).unwrap();
            let mut writer = std::io::BufWriter::new(file);
            let pad = [b'x'; 250];
            for idx in 0..line_count {
                let prefix = format!("LINE_{idx:07}_");
                writer.write_all(prefix.as_bytes()).unwrap();
                writer
                    .write_all(&pad[..content_width - prefix.len()])
                    .unwrap();
                writer.write_all(b"\n").unwrap();
            }
            writer.flush().unwrap();
        }

        let index = build_text_line_index(&path, None, None).expect("build index");
        assert_eq!(index.total_lines, line_count);
        assert!(index.count_complete);
        assert_eq!(index.file_size, total_size);
        assert_eq!(index.truncated_lines_seen, 0);
        assert_eq!(index.stride, TEXT_LINE_INDEX_STRIDE);
        assert_eq!(index.checkpoints[0], 0);
        assert_eq!(index.checkpoints[1], 1024 * (content_width as u64 + 1));

        let (first_page, has_more) = read_text_line_page(&index, 0, 3, None).unwrap();
        assert_eq!(first_page.len(), 3);
        assert!(has_more);
        assert_eq!(first_page[0].rowid, Some(1));
        assert_eq!(first_page[0].values[0], CellValue::Int(1));
        match &first_page[0].values[1] {
            CellValue::Text(text) => {
                assert!(text.starts_with("LINE_0000000_"));
                assert_eq!(text.len(), content_width);
            }
            other => panic!("unexpected cell value: {other:?}"),
        }

        // Cross a sparse checkpoint boundary (0-based line 1024 uses checkpoint 1).
        let (checkpoint_page, more) = read_text_line_page(&index, 1024, 2, None).unwrap();
        assert_eq!(checkpoint_page.len(), 2);
        assert!(more);
        assert_eq!(checkpoint_page[0].rowid, Some(1025));
        assert!(matches!(
            &checkpoint_page[0].values[1],
            CellValue::Text(text) if text.starts_with("LINE_0001024_")
        ));

        let last_start = line_count - 1;
        let (last_page, last_more) = read_text_line_page(&index, last_start, 10, None).unwrap();
        assert_eq!(last_page.len(), 1);
        assert!(!last_more);
        assert_eq!(last_page[0].rowid, Some(line_count as i64));
        assert_eq!(last_page[0].values[0], CellValue::Int(line_count as i64));
        match &last_page[0].values[1] {
            CellValue::Text(text) => {
                assert!(text.starts_with("LINE_0139999_"));
                assert_eq!(text.len(), content_width);
            }
            other => panic!("unexpected last cell value: {other:?}"),
        }

        let (empty_page, empty_more) = read_text_line_page(&index, line_count, 10, None).unwrap();
        assert!(empty_page.is_empty());
        assert!(!empty_more);

        let mut seen = 0u64;
        let cancel = AtomicBool::new(false);
        scan_text_lines_streaming(&index, Some(&cancel), |line_no, row| {
            seen += 1;
            assert_eq!(line_no, seen);
            assert_eq!(row.rowid, Some(seen as i64));
            Ok(true)
        })
        .unwrap();
        assert_eq!(seen, line_count);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn text_line_index_marks_single_line_truncation() {
        let path = unique_temp_path("n04_truncated_line");
        let mut content = vec![b'A'; MAX_LINE_BYTES + 1024];
        content.extend_from_slice(b"\nsecond\n");
        std::fs::write(&path, &content).unwrap();

        let index = build_text_line_index(&path, None, None).unwrap();
        assert_eq!(index.total_lines, 2);
        assert!(index.count_complete);
        assert_eq!(index.truncated_lines_seen, 1);

        let (page, has_more) = read_text_line_page(&index, 0, 1, None).unwrap();
        assert_eq!(page.len(), 1);
        assert!(has_more);
        match &page[0].values[1] {
            CellValue::Text(text) => {
                assert!(text.contains("[已截断"));
                assert!(text.ends_with(TRUNCATED_LINE_MARKER));
            }
            other => panic!("unexpected cell value: {other:?}"),
        }

        let (next_page, next_more) = read_text_line_page(&index, 1, 5, None).unwrap();
        assert_eq!(next_page.len(), 1);
        assert!(!next_more);
        assert_eq!(next_page[0].rowid, Some(2));
        assert_eq!(
            next_page[0].values[1],
            CellValue::Text("second".to_string())
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn n09_search_preview_centers_on_mid_long_line_match() {
        let path = unique_temp_path("n09_mid_match");
        let mut content = String::new();
        content.push_str(&"Z".repeat(1000));
        content.push_str("MID_NEEDLE");
        content.push_str(&"Q".repeat(1000));
        content.push('\n');
        std::fs::write(&path, content).unwrap();

        let result = search_text_log(&path, "MID_NEEDLE", false, false, false, 10, None).unwrap();
        assert_eq!(result.total_matches, 1);
        assert_eq!(result.matches.len(), 1);
        assert!(
            result.matches[0].preview.contains("MID_NEEDLE"),
            "preview must include mid-line match: {}",
            result.matches[0].preview
        );
        assert!(result.matches[0].preview.chars().count() <= MAX_LOG_PREVIEW_CHARS);

        let _ = std::fs::remove_file(&path);
    }
}
