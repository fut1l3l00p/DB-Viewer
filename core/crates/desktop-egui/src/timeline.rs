//! Universal forensic timeline visualization modal (v0.4.0 roadmap item).
//! Consumes standard `app_timeline` plugin output (`{"events": [...]}` or `[...]`),
//! renders a clickable daily bar distribution chart, supports keyword/source/category
//! filtering, and provides jump actions back to Hex offsets or matching SQLite rows.

use std::collections::{BTreeMap, HashSet};

use eframe::egui::{
    self, Color32, CornerRadius, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Vec2,
};
use futileviewer_service::{DatasetId, RawTarget, SourceId, SourceInfo};
use serde_json::Value;

use crate::state::{CenterTab, FutileViewerApp};
use crate::theme::{STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TYPE_INT};

/// Hard budgets for timeline file import and rendering (K-08).
pub const MAX_TIMELINE_FILE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_TIMELINE_EVENTS: usize = 50_000;

/// Plausible Unix epoch-seconds window (1900-01-01 .. 2200-01-01) used to reject
/// mis-scaled `raw_ts` values (ms/us/ns) that would corrupt chronological ordering.
const MIN_REASONABLE_RAW_TS_SECS: f64 = -2_208_988_800.0;
const MAX_REASONABLE_RAW_TS_SECS: f64 = 7_258_118_400.0;

fn is_reasonable_raw_ts(v: f64) -> bool {
    v.is_finite() && (MIN_REASONABLE_RAW_TS_SECS..=MAX_REASONABLE_RAW_TS_SECS).contains(&v)
}

/// Result of bounded timeline parsing, including whether the event budget was hit.
#[derive(Clone, Debug, PartialEq)]
pub struct TimelineParseResult {
    pub events: Vec<TimelineEvent>,
    pub truncated: bool,
}

/// Fingerprint-keyed per-event-list cache so the UI never rebuilds buckets /
/// sources / categories or allowed days in O(N) each frame (DS-11 / GLM-38/39).
#[derive(Clone, Debug, PartialEq, Eq)]
struct TimelineFilterKey {
    day_filter: Option<String>,
    source_filter: String,
    category_filter: String,
    query_lower: String,
    allowed_range: Option<(usize, usize)>,
}

#[derive(Clone, Debug, Default)]
pub struct TimelineDerivedCache {
    pub version: u64,
    ptr: usize,
    len: usize,
    pub buckets: Vec<(String, usize)>,
    pub sources: Vec<String>,
    pub categories: Vec<String>,
    allowed_range: Option<(usize, usize)>,
    pub allowed_days: HashSet<String>,
    filtered_key: Option<TimelineFilterKey>,
    filtered: Vec<usize>,
}

impl TimelineDerivedCache {
    pub fn is_current(&self, version: u64, ptr: usize, len: usize) -> bool {
        self.version == version && self.ptr == ptr && self.len == len
    }

    pub fn rebuild(&mut self, events: &[TimelineEvent], version: u64, ptr: usize) {
        self.version = version;
        self.ptr = ptr;
        self.len = events.len();
        self.buckets = bucket_events_by_day(events);
        self.sources = events
            .iter()
            .map(|e| e.source.clone())
            .filter(|s| !s.is_empty())
            .collect();
        self.sources.sort();
        self.sources.dedup();
        self.categories = events
            .iter()
            .map(|e| e.category.clone())
            .filter(|s| !s.is_empty())
            .collect();
        self.categories.sort();
        self.categories.dedup();
        self.allowed_range = None;
        self.allowed_days.clear();
        self.filtered_key = None;
        self.filtered.clear();
    }

    pub fn ensure_allowed_days(&mut self, start: usize, end: usize) {
        let max_idx = self.buckets.len().saturating_sub(1);
        let end = end.min(max_idx);
        let start = start.min(end);
        let key = (start, end);
        if self.allowed_range == Some(key) {
            return;
        }
        self.allowed_days.clear();
        if !self.buckets.is_empty() && start <= end {
            for (day, _) in &self.buckets[start..=end] {
                self.allowed_days.insert(day.clone());
            }
        }
        self.allowed_range = Some(key);
        self.filtered_key = None;
    }

    pub fn ensure_filtered(
        &mut self,
        events: &[TimelineEvent],
        day_filter: Option<&str>,
        source_filter: &str,
        category_filter: &str,
        query_lower: &str,
    ) -> &[usize] {
        let key = TimelineFilterKey {
            day_filter: day_filter.map(str::to_string),
            source_filter: source_filter.to_string(),
            category_filter: category_filter.to_string(),
            query_lower: query_lower.to_string(),
            allowed_range: self.allowed_range,
        };
        if self.filtered_key.as_ref() != Some(&key) {
            let allowed_days = &self.allowed_days;
            self.filtered = events
                .iter()
                .enumerate()
                .filter(|(_, ev)| {
                    allowed_days.contains(ev.day.as_str())
                        && event_matches_filter(
                            ev,
                            day_filter,
                            source_filter,
                            category_filter,
                            query_lower,
                        )
                })
                .map(|(i, _)| i)
                .collect();
            self.filtered_key = Some(key);
        }
        &self.filtered
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TimelineEvent {
    pub timestamp: String,
    pub day: String,
    pub raw_ts: Option<f64>,
    /// Normalized Unix epoch seconds used for timezone-aware chronological sorting (K-09).
    pub sort_key_secs: Option<f64>,
    /// Precomputed lowercase haystack so per-frame filtering allocates zero Strings (K-08).
    pub search_haystack: String,
    pub source: String,
    pub category: String,
    pub peer: String,
    pub summary: String,
    pub meta: String,
    pub table: Option<String>,
    pub rowid: Option<i64>,
    pub offset: Option<u64>,
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Pure-Rust ISO/RFC-3339 timestamp parser returning Unix epoch seconds.
/// Supports `T`/space separators, missing timezone (treated as UTC),
/// `HH:MM` without seconds, fractional seconds, and `Z` / `±HH:MM` / `±HHMM` (K-09 / GLM-36).
fn parse_rfc3339_unix_secs(raw: &str) -> Option<f64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 16 {
        return None;
    }
    let date_sep = b[4];
    if !(date_sep == b'-' || date_sep == b'/') || b[7] != date_sep {
        return None;
    }
    if !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let min: u32 = s.get(14..16)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
    {
        return None;
    }
    let mut idx = 16usize;
    let sec: u32 = if idx < b.len() && b[idx] == b':' {
        idx += 1;
        let sec_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() && idx < sec_start + 2 {
            idx += 1;
        }
        if idx != sec_start + 2 {
            return None;
        }
        let v = s.get(sec_start..idx)?.parse().ok()?;
        if v > 60 {
            return None;
        }
        v
    } else {
        0
    };
    let mut frac = 0.0_f64;
    if idx < b.len() && (b[idx] == b'.' || b[idx] == b',') {
        idx += 1;
        let start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx > start {
            let digits = s.get(start..idx)?;
            if let Ok(v) = format!("0.{digits}").parse::<f64>() {
                frac = v;
            }
        }
    }
    let tz_offset_secs: i64 = if idx >= b.len() || b[idx] == b'Z' || b[idx] == b'z' {
        // Z requires end-of-string after it (trimmed input).
        if idx < b.len() && idx + 1 != b.len() {
            return None;
        }
        0
    } else if b[idx] == b'+' || b[idx] == b'-' {
        let sign = if b[idx] == b'-' { -1 } else { 1 };
        let (oh, om, consumed) = if idx + 6 <= b.len() && b[idx + 3] == b':' {
            let oh: i64 = s.get(idx + 1..idx + 3)?.parse().ok()?;
            let om: i64 = s.get(idx + 4..idx + 6)?.parse().ok()?;
            (oh, om, 6usize)
        } else if idx + 5 <= b.len() {
            let oh: i64 = s.get(idx + 1..idx + 3)?.parse().ok()?;
            let om: i64 = s.get(idx + 3..idx + 5)?.parse().ok()?;
            (oh, om, 5usize)
        } else {
            return None;
        };
        if oh > 23 || om > 59 || idx + consumed != b.len() {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total_secs = days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec)
        - tz_offset_secs;
    Some(total_secs as f64 + frac)
}

fn build_search_haystack(
    timestamp: &str,
    source: &str,
    category: &str,
    peer: &str,
    summary: &str,
    meta: &str,
) -> String {
    format!("{timestamp}\0{source}\0{category}\0{peer}\0{summary}\0{meta}").to_lowercase()
}

/// Read a timeline JSON/JSONL file under `MAX_TIMELINE_FILE_BYTES` (K-08).
pub fn read_timeline_file_bounded(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| format!("读取文件失败: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_TIMELINE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取文件失败: {e}"))?;
    if buf.len() as u64 > MAX_TIMELINE_FILE_BYTES {
        return Err(format!(
            "时间线文件超过 {} MiB 安全上限，已拒绝全量载入",
            MAX_TIMELINE_FILE_BYTES / (1024 * 1024)
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("时间线文件不是有效 UTF-8: {e}"))
}

/// Extract a `YYYY-MM-DD` day bucket from an ISO timestamp string without
/// panicking on non-ASCII or short UTF-8 inputs (N-50).
fn extract_day_bucket(ts: &str) -> String {
    let trimmed = ts.trim();
    let b = trimmed.as_bytes();
    if b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        if let Some(prefix) = trimmed.get(..10) {
            return prefix.to_string();
        }
    }
    "未知日期".to_string()
}

/// Format a compact chart axis label for a day bucket without byte-slicing
/// across UTF-8 character boundaries (N-50).
fn format_short_day(day: &str) -> &str {
    let b = day.as_bytes();
    if day.is_ascii() && b.len() >= 10 && b[4] == b'-' && b[7] == b'-' {
        if let Some(sub) = day.get(5..10) {
            return sub;
        }
    }
    if day == "未知日期" {
        "未知"
    } else {
        day
    }
}

/// Result of resolving a timeline event's `source` field against currently
/// opened evidence sources (N-53).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceMatch {
    Active(SourceId),
    OtherOpen(SourceId),
    Unmatched(String),
    Ambiguous,
}

fn normalize_source_path(raw: &str) -> String {
    raw.trim().replace('\\', "/").to_ascii_lowercase()
}

fn source_basename(normalized: &str) -> &str {
    normalized.rsplit('/').next().unwrap_or(normalized)
}

/// Match `ev_source` to a unique open source, preventing cross-source jumps
/// onto the wrong active evidence file (N-53).
pub fn resolve_event_source(
    ev_source: &str,
    sources: &[SourceInfo],
    active_source_id: Option<&SourceId>,
) -> SourceMatch {
    let trimmed = ev_source.trim();
    if trimmed.is_empty() {
        return match sources {
            [] => SourceMatch::Unmatched(String::new()),
            [single] if active_source_id == Some(&single.id) => {
                SourceMatch::Active(single.id.clone())
            }
            [single] => SourceMatch::OtherOpen(single.id.clone()),
            _ => SourceMatch::Ambiguous,
        };
    }

    // 1. Exact SourceId match.
    if let Some(found) = sources.iter().find(|s| s.id.as_str() == trimmed) {
        return if active_source_id == Some(&found.id) {
            SourceMatch::Active(found.id.clone())
        } else {
            SourceMatch::OtherOpen(found.id.clone())
        };
    }

    // 2. Normalized full-path match.
    let norm = normalize_source_path(trimmed);
    let path_hits: Vec<&SourceInfo> = sources
        .iter()
        .filter(|s| normalize_source_path(&s.path) == norm)
        .collect();
    if path_hits.len() == 1 {
        let found = path_hits[0];
        return if active_source_id == Some(&found.id) {
            SourceMatch::Active(found.id.clone())
        } else {
            SourceMatch::OtherOpen(found.id.clone())
        };
    }
    if path_hits.len() > 1 {
        return SourceMatch::Ambiguous;
    }

    // 3. Basename / display name match (only when unambiguous).
    let base = source_basename(&norm);
    let name_hits: Vec<&SourceInfo> = sources
        .iter()
        .filter(|s| {
            s.name.to_ascii_lowercase() == base
                || source_basename(&normalize_source_path(&s.path)) == base
        })
        .collect();
    match name_hits.as_slice() {
        [found] if active_source_id == Some(&found.id) => SourceMatch::Active(found.id.clone()),
        [found] => SourceMatch::OtherOpen(found.id.clone()),
        [] => SourceMatch::Unmatched(trimmed.to_string()),
        _ => SourceMatch::Ambiguous,
    }
}

fn timeline_event_from_value(item: &Value) -> Option<TimelineEvent> {
    let obj = item.as_object()?;
    let timestamp = value_as_opt_str(obj.get("timestamp"));
    let day = extract_day_bucket(&timestamp);
    let raw_ts = obj
        .get("raw_ts")
        .and_then(Value::as_f64)
        .filter(|v| is_reasonable_raw_ts(*v));
    let sort_key_secs = raw_ts.or_else(|| parse_rfc3339_unix_secs(&timestamp));
    let source = value_as_opt_str(obj.get("source"));
    let category = value_as_opt_str(obj.get("category"));
    let peer = value_as_opt_str(obj.get("peer"));
    let summary = value_as_opt_str(obj.get("summary"));
    let meta = value_as_opt_str(obj.get("meta"));
    let search_haystack =
        build_search_haystack(&timestamp, &source, &category, &peer, &summary, &meta);
    let table = obj
        .get("table")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    let rowid = obj.get("rowid").and_then(Value::as_i64);
    let offset = obj.get("offset").and_then(Value::as_u64);
    Some(TimelineEvent {
        timestamp,
        day,
        raw_ts,
        sort_key_secs,
        search_haystack,
        source,
        category,
        peer,
        summary,
        meta,
        table,
        rowid,
        offset,
    })
}

fn sort_timeline_events(events: &mut [TimelineEvent]) {
    // K-09: Sort descending by actual instant (`raw_ts` or parsed RFC-3339), placing unknown timestamps last.
    events.sort_by(|a, b| match (a.sort_key_secs, b.sort_key_secs) {
        (Some(ta), Some(tb)) => tb
            .total_cmp(&ta)
            .then_with(|| b.timestamp.cmp(&a.timestamp)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b.timestamp.cmp(&a.timestamp),
    });
}

/// Parse plugin output JSON with a hard 50,000-event budget; `truncated` is
/// true whenever additional event candidates existed beyond the budget.
pub fn parse_timeline_events_with_truncation(value: &Value) -> Result<TimelineParseResult, String> {
    let items = if let Some(arr) = value.as_array() {
        arr
    } else if let Some(arr) = value.get("events").and_then(Value::as_array) {
        arr
    } else {
        return Err("未找到 events 数组（期望 {\"events\": [...]} 或 [...]）".to_string());
    };

    let mut events = Vec::with_capacity(items.len().min(MAX_TIMELINE_EVENTS));
    let mut truncated = false;
    for item in items.iter() {
        if events.len() >= MAX_TIMELINE_EVENTS {
            truncated = true;
            break;
        }
        if let Some(ev) = timeline_event_from_value(item) {
            events.push(ev);
        }
    }
    sort_timeline_events(&mut events);
    Ok(TimelineParseResult { events, truncated })
}

/// Parse plugin output JSON (`{"events": [...]}` or `[...]`) into structured timeline events.
pub fn parse_timeline_events(value: &Value) -> Result<Vec<TimelineEvent>, String> {
    parse_timeline_events_with_truncation(value).map(|r| r.events)
}

fn parse_jsonl_with_cap(text: &str, max_events: usize) -> Result<TimelineParseResult, String> {
    let mut events = Vec::with_capacity(max_events.min(4096));
    let mut truncated = false;
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if events.len() >= max_events {
            // DS-11: stop immediately once the cap is hit; do not parse/materialize later lines.
            truncated = true;
            break;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("解析 JSON/JSONL 失败（第 {} 行）: {e}", idx + 1))?;
        if let Some(ev) = timeline_event_from_value(&val) {
            events.push(ev);
        }
    }
    if events.is_empty() && !truncated {
        return Err("文件内容为空或不是有效 JSON/JSONL".to_string());
    }
    sort_timeline_events(&mut events);
    Ok(TimelineParseResult { events, truncated })
}

/// Parse either a single JSON document or JSONL with immediate truncation at
/// `MAX_TIMELINE_EVENTS` (DS-11).
pub fn parse_timeline_text_with_truncation(raw: &str) -> Result<TimelineParseResult, String> {
    if raw.len() as u64 > MAX_TIMELINE_FILE_BYTES {
        return Err(format!(
            "时间线内容超过 {} MiB 安全上限，已拒绝解析",
            MAX_TIMELINE_FILE_BYTES / (1024 * 1024)
        ));
    }
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if let Ok(val) = serde_json::from_str::<Value>(text) {
        if val.is_array() || val.get("events").and_then(Value::as_array).is_some() {
            return parse_timeline_events_with_truncation(&val);
        }
        if let Some(obj) = val.as_object() {
            let looks_like_event = [
                "timestamp",
                "raw_ts",
                "summary",
                "source",
                "category",
                "peer",
                "meta",
                "table",
                "rowid",
                "offset",
            ]
            .iter()
            .any(|k| obj.contains_key(*k));
            if looks_like_event {
                return parse_timeline_events_with_truncation(&Value::Array(vec![val]));
            }
        }
        return parse_timeline_events_with_truncation(&val);
    }
    parse_jsonl_with_cap(text, MAX_TIMELINE_EVENTS)
}

/// Parse either a single JSON document (`{"events": [...]}` or `[...]`) or a
/// newline-delimited JSONL file containing one event object per line, including
/// single-line JSONL objects and optional leading UTF-8 BOM (N-50 / N-56).
#[cfg(test)]
pub fn parse_timeline_text(raw: &str) -> Result<Vec<TimelineEvent>, String> {
    parse_timeline_text_with_truncation(raw).map(|r| r.events)
}

fn value_as_opt_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Group events into chronologically sorted `(day, count)` bars.
pub fn bucket_events_by_day(events: &[TimelineEvent]) -> Vec<(String, usize)> {
    let mut map: BTreeMap<String, usize> = BTreeMap::new();
    for ev in events {
        *map.entry(ev.day.clone()).or_insert(0) += 1;
    }
    map.into_iter().collect()
}

pub fn event_matches_filter(
    ev: &TimelineEvent,
    day_filter: Option<&str>,
    source_filter: &str,
    category_filter: &str,
    keyword_lower: &str,
) -> bool {
    if let Some(d) = day_filter {
        if ev.day != d {
            return false;
        }
    }
    if !source_filter.is_empty() && ev.source != source_filter {
        return false;
    }
    if !category_filter.is_empty() && ev.category != category_filter {
        return false;
    }
    if !keyword_lower.is_empty() && !ev.search_haystack.contains(keyword_lower) {
        return false;
    }
    true
}

const SOURCE_PALETTE: [Color32; 6] = [
    Color32::from_rgb(14, 165, 233), // sky
    Color32::from_rgb(16, 185, 129), // emerald
    Color32::from_rgb(245, 158, 11), // amber
    Color32::from_rgb(139, 92, 246), // violet
    Color32::from_rgb(244, 63, 94),  // rose
    Color32::from_rgb(20, 184, 166), // teal
];

pub fn source_color(source: &str) -> Color32 {
    let mut hash = 0u32;
    for b in source.bytes() {
        hash = hash.wrapping_mul(31).wrapping_add(u32::from(b));
    }
    SOURCE_PALETTE[(hash as usize) % SOURCE_PALETTE.len()]
}

fn csv_escape_field(raw: &str) -> String {
    let neutralized = match raw.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{raw}"),
        _ => raw.to_string(),
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

/// Format filtered timeline events as UTF-8 BOM CSV with formula-injection neutralization.
pub fn format_timeline_csv(events: &[&TimelineEvent]) -> String {
    let mut out = String::from(
        "\u{feff}timestamp,day,source,category,peer,summary,meta,table,rowid,offset\r\n",
    );
    for ev in events {
        let fields = [
            ev.timestamp.as_str(),
            ev.day.as_str(),
            ev.source.as_str(),
            ev.category.as_str(),
            ev.peer.as_str(),
            ev.summary.as_str(),
            ev.meta.as_str(),
            ev.table.as_deref().unwrap_or(""),
        ];
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape_field(f));
        }
        out.push(',');
        if let Some(r) = ev.rowid {
            out.push_str(&r.to_string());
        }
        out.push(',');
        if let Some(o) = ev.offset {
            out.push_str(&o.to_string());
        }
        out.push_str("\r\n");
    }
    out
}

/// Format filtered timeline events as JSON Lines.
pub fn format_timeline_jsonl(events: &[&TimelineEvent]) -> String {
    let mut out = String::new();
    for ev in events {
        let val = serde_json::json!({
            "timestamp": ev.timestamp,
            "day": ev.day,
            "raw_ts": ev.raw_ts,
            "source": ev.source,
            "category": ev.category,
            "peer": ev.peer,
            "summary": ev.summary,
            "meta": ev.meta,
            "table": ev.table,
            "rowid": ev.rowid,
            "offset": ev.offset,
        });
        out.push_str(&val.to_string());
        out.push('\n');
    }
    out
}

pub fn render_timeline_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    // Top actions bar
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!app.timeline_loading, egui::Button::new("从插件结果导入"))
            .clicked()
        {
            // DS-11 / GLM-07: JSON parsing runs on a background thread.
            app.import_plugin_timeline_async(ctx);
        }
        if ui
            .add_enabled(
                !app.timeline_loading,
                egui::Button::new("打开时间线 JSON/JSONL…"),
            )
            .clicked()
        {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("JSON / JSONL", &["json", "jsonl"])
                .pick_file()
            {
                app.load_timeline_file_async(ctx, path);
            }
        }
        if ui.button("清空").clicked() {
            app.clear_timeline();
        }
        if app.timeline_loading {
            ui.spinner();
        }
        ui.label(
            RichText::new(format!("共 {} 条事件", app.timeline_events.len()))
                .small()
                .color(TEXT_MUTED),
        );
        if app.timeline_truncated {
            ui.label(
                RichText::new(format!(
                    "⚠ 已达 {} 条上限，后续事件已截断",
                    MAX_TIMELINE_EVENTS
                ))
                .small()
                .strong()
                .color(STATUS_WARN),
            );
        }
    });

    if app.timeline_events.is_empty() {
        ui.add_space(16.0);
        ui.label(
            RichText::new(
                "尚未加载时间线事件。可在「插件」弹窗运行 app_timeline 类插件后点击「从插件结果导入」，或打开符合 {\"events\": [...]} 结构的 JSON 文件。",
            )
            .color(TEXT_SECONDARY),
        );
        return;
    }

    // DS-11: refresh derived buckets/sources/categories only when events changed.
    app.sync_timeline_cache();

    // Daily distribution bar chart (clickable day filter + range zoom sliders)
    let all_bucket_count = app.timeline_derived_cache.buckets.len();
    let max_idx = all_bucket_count.saturating_sub(1);
    app.timeline_range_start = app.timeline_range_start.min(max_idx);
    app.timeline_range_end = app
        .timeline_range_end
        .min(max_idx)
        .max(app.timeline_range_start);
    let range_start = app.timeline_range_start;
    let range_end = app.timeline_range_end;
    let buckets: Vec<(String, usize)> = app
        .timeline_derived_cache
        .buckets
        .iter()
        .skip(range_start)
        .take(range_end - range_start + 1)
        .cloned()
        .collect();
    let start_label = app
        .timeline_derived_cache
        .buckets
        .get(range_start)
        .map(|(d, _)| d.clone())
        .unwrap_or_default();
    let end_label = app
        .timeline_derived_cache
        .buckets
        .get(range_end)
        .map(|(d, _)| d.clone())
        .unwrap_or_default();
    let max_count = buckets.iter().map(|(_, c)| *c).max().unwrap_or(1).max(1);
    let chart_h = 88.0;
    let chart_frame = egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(240, 249, 255, 224))
        .stroke(Stroke::new(1.0, app.theme.hairline()))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(8));
    chart_frame.show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("按日分布（点击柱条筛选日期）")
                    .small()
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            if let Some(ref active_day) = app.timeline_day_filter {
                ui.label(
                    RichText::new(format!("当前筛选: {active_day}"))
                        .small()
                        .color(app.theme.accent()),
                );
                if ui.small_button("全部日期").clicked() {
                    app.timeline_day_filter = None;
                }
            }
            if all_bucket_count >= 2 {
                ui.separator();
                ui.label(RichText::new("缩放范围:").small().color(TEXT_MUTED));
                ui.add(
                    egui::Slider::new(&mut app.timeline_range_start, 0..=max_idx)
                        .show_value(false)
                        .text(format_short_day(&start_label)),
                );
                ui.add(
                    egui::Slider::new(
                        &mut app.timeline_range_end,
                        app.timeline_range_start..=max_idx,
                    )
                    .show_value(false)
                    .text(format_short_day(&end_label)),
                );
                if (app.timeline_range_start > 0 || app.timeline_range_end < max_idx)
                    && ui.small_button("重置缩放").clicked()
                {
                    app.timeline_range_start = 0;
                    app.timeline_range_end = max_idx;
                }
            }
        });
        ui.add_space(4.0);
        ScrollArea::horizontal()
            .id_salt("timeline_day_chart_hscroll")
            .show(ui, |ui| {
                let bar_w = 24.0_f32;
                let gap = 6.0_f32;
                let total_w = (buckets.len() as f32 * (bar_w + gap)).max(ui.available_width());
                let (chart_rect, _) =
                    ui.allocate_exact_size(Vec2::new(total_w, chart_h), Sense::hover());
                let plot_bottom = chart_rect.bottom() - 18.0;
                let plot_h = (chart_h - 32.0).max(16.0);
                for (idx, (day, count)) in buckets.iter().enumerate() {
                    let x = chart_rect.left() + idx as f32 * (bar_w + gap) + 4.0;
                    let frac = (*count as f32 / max_count as f32).clamp(0.08, 1.0);
                    let bh = plot_h * frac;
                    let bar_rect = Rect::from_min_max(
                        Pos2::new(x, plot_bottom - bh),
                        Pos2::new(x + bar_w, plot_bottom),
                    );
                    let hit_rect = Rect::from_min_max(
                        Pos2::new(x, chart_rect.top()),
                        Pos2::new(x + bar_w, chart_rect.bottom()),
                    );
                    let resp = ui.interact(
                        hit_rect,
                        egui::Id::NULL.with(("tl_day_bar", idx)),
                        Sense::click(),
                    );
                    let is_selected = app.timeline_day_filter.as_deref() == Some(day.as_str());
                    let fill = if is_selected {
                        app.theme.accent()
                    } else if resp.hovered() {
                        app.theme.accent_soft(190)
                    } else {
                        app.theme.accent_soft(128)
                    };
                    ui.painter()
                        .rect_filled(bar_rect, CornerRadius::same(4), fill);
                    let short_day = format_short_day(day);
                    ui.painter().text(
                        Pos2::new(bar_rect.center().x, chart_rect.bottom() - 2.0),
                        egui::Align2::CENTER_BOTTOM,
                        short_day,
                        egui::FontId::proportional(9.5),
                        TEXT_MUTED,
                    );
                    if resp
                        .on_hover_text(format!("{day}: {count} 条事件"))
                        .clicked()
                    {
                        if is_selected {
                            app.timeline_day_filter = None;
                        } else {
                            app.timeline_day_filter = Some(day.clone());
                        }
                    }
                }
            });
    });

    ui.add_space(6.0);
    // DS-11 / GLM-38: refresh cached allowed-days only when range changes.
    app.timeline_derived_cache
        .ensure_allowed_days(app.timeline_range_start, app.timeline_range_end);
    // Filter row (cache refs borrowed immutably; apply local edits after the closure)
    let mut query_edit = app.timeline_query.clone();
    let mut source_edit = app.timeline_source_filter.clone();
    let mut category_edit = app.timeline_category_filter.clone();
    {
        let sources = &app.timeline_derived_cache.sources;
        let categories = &app.timeline_derived_cache.categories;
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut query_edit)
                    .hint_text("筛选摘要 / 对象 / 来源...")
                    .desired_width(210.0),
            );
            egui::ComboBox::from_id_salt("tl_source_filter")
                .selected_text(if source_edit.is_empty() {
                    "来源: 全部"
                } else {
                    source_edit.as_str()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut source_edit, String::new(), "全部来源");
                    for s in sources {
                        ui.selectable_value(&mut source_edit, s.clone(), s);
                    }
                });
            egui::ComboBox::from_id_salt("tl_cat_filter")
                .selected_text(if category_edit.is_empty() {
                    "类别: 全部"
                } else {
                    category_edit.as_str()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut category_edit, String::new(), "全部类别");
                    for c in categories {
                        ui.selectable_value(&mut category_edit, c.clone(), c);
                    }
                });
        });
    }
    app.timeline_query = query_edit;
    app.timeline_source_filter = source_edit;
    app.timeline_category_filter = category_edit;

    let kw = app.timeline_query.trim().to_lowercase();
    let filtered = app
        .timeline_derived_cache
        .ensure_filtered(
            &app.timeline_events,
            app.timeline_day_filter.as_deref(),
            &app.timeline_source_filter,
            &app.timeline_category_filter,
            &kw,
        )
        .to_vec();

    let mut export_csv_clicked = false;
    let mut export_jsonl_clicked = false;
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!(
                "匹配 {} / {} 条",
                filtered.len(),
                app.timeline_events.len()
            ))
            .small()
            .color(TEXT_MUTED),
        );
        if ui
            .add_enabled(!filtered.is_empty(), egui::Button::new("导出 CSV").small())
            .clicked()
        {
            export_csv_clicked = true;
        }
        if ui
            .add_enabled(
                !filtered.is_empty(),
                egui::Button::new("导出 JSONL").small(),
            )
            .clicked()
        {
            export_jsonl_clicked = true;
        }
    });
    if export_csv_clicked || export_jsonl_clicked {
        let (ext, label, kind) = if export_csv_clicked {
            ("csv", "CSV", "timeline_csv")
        } else {
            ("jsonl", "JSONL", "timeline_jsonl")
        };
        if let Some(path) = rfd::FileDialog::new()
            .add_filter(label, &[ext])
            .set_file_name(format!("timeline.{ext}"))
            .save_file()
        {
            // GLM-39: pass shared Arc snapshot + lightweight indices, no deep event clone.
            let indices = filtered.clone();
            let events_shared = app.timeline_events_shared();
            app.export_timeline_guarded_async(
                ctx,
                path,
                events_shared,
                indices,
                export_csv_clicked,
                kind,
            );
        }
    }
    ui.add_space(2.0);

    let mut jump_hex: Option<(SourceId, u64)> = None;
    let mut jump_table: Option<(SourceId, String, Option<i64>)> = None;
    let mut switch_source: Option<SourceId> = None;
    let mut copy_text: Option<String> = None;

    ScrollArea::vertical()
        .id_salt("timeline_events_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for idx in filtered.into_iter().take(1000) {
                let ev = &app.timeline_events[idx];
                let card = egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(245, 251, 255, 240))
                    .stroke(Stroke::new(1.0, app.theme.hairline()))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(10, 6));
                card.show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(if ev.timestamp.is_empty() {
                                "—"
                            } else {
                                &ev.timestamp
                            })
                            .small()
                            .monospace()
                            .color(TYPE_INT),
                        );
                        if !ev.category.is_empty() {
                            ui.label(
                                RichText::new(&ev.category)
                                    .small()
                                    .strong()
                                    .color(STATUS_WARN),
                            );
                        }
                        if !ev.source.is_empty() {
                            let dot_color = source_color(&ev.source);
                            let label = match app.aliases.get(&ev.source) {
                                Some(alias) => format!("● {alias} ({})", ev.source),
                                None => format!("● {}", ev.source),
                            };
                            ui.label(RichText::new(label).small().strong().color(dot_color));
                        }
                        if !ev.peer.is_empty() {
                            ui.label(
                                RichText::new(format!("⇄ {}", ev.peer))
                                    .small()
                                    .color(TEXT_SECONDARY),
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("复制").clicked() {
                                copy_text = Some(format!(
                                    "[{}] [{}] {} {} {}",
                                    ev.timestamp, ev.source, ev.category, ev.peer, ev.summary
                                ));
                            }
                            if ev.offset.is_some() || ev.table.is_some() {
                                let src_match = resolve_event_source(
                                    &ev.source,
                                    &app.sources,
                                    app.active_source_id.as_ref(),
                                );
                                match src_match {
                                    SourceMatch::Active(sid) => {
                                        if let Some(off) = ev.offset {
                                            if ui.small_button(format!("Hex 0x{off:X}")).clicked() {
                                                jump_hex = Some((sid.clone(), off));
                                            }
                                        }
                                        if let Some(ref tbl) = ev.table {
                                            if ui.small_button("跳转表").clicked() {
                                                jump_table = Some((sid, tbl.clone(), ev.rowid));
                                            }
                                        }
                                    }
                                    SourceMatch::OtherOpen(sid) => {
                                        if ui
                                            .small_button("切至来源")
                                            .on_hover_text(
                                                "该事件属于另一个已打开证据源，点击先切换至对应源后再跳转",
                                            )
                                            .clicked()
                                        {
                                            switch_source = Some(sid);
                                        }
                                    }
                                    SourceMatch::Unmatched(ref src_name) => {
                                        let tip = if src_name.is_empty() {
                                            "当前未打开任何证据源，无法跳转".to_string()
                                        } else {
                                            format!(
                                                "事件来源「{src_name}」与当前已打开证据源不匹配，禁止跨源误跳"
                                            )
                                        };
                                        if let Some(off) = ev.offset {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new(format!("Hex 0x{off:X}")).small(),
                                            )
                                            .on_disabled_hover_text(&tip);
                                        }
                                        if ev.table.is_some() {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new("跳转表").small(),
                                            )
                                            .on_disabled_hover_text(&tip);
                                        }
                                    }
                                    SourceMatch::Ambiguous => {
                                        let tip = "事件来源缺失或与多个已打开证据源重名，请先确认来源后再跳转";
                                        if let Some(off) = ev.offset {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new(format!("Hex 0x{off:X}")).small(),
                                            )
                                            .on_disabled_hover_text(tip);
                                        }
                                        if ev.table.is_some() {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new("跳转表").small(),
                                            )
                                            .on_disabled_hover_text(tip);
                                        }
                                    }
                                }
                            }
                        });
                    });
                    if !ev.summary.is_empty() {
                        ui.label(RichText::new(&ev.summary).small().color(TEXT_PRIMARY));
                    }
                });
                ui.add_space(3.0);
            }
        });

    if let Some(txt) = copy_text {
        ctx.copy_text(txt);
        app.set_toast(false, "已复制事件摘要");
    }
    if let Some(sid) = switch_source {
        app.select_source(ctx, sid);
        app.set_toast(false, "已切换至事件来源，请确认后再次点击跳转");
    }
    if let Some((sid, off)) = jump_hex {
        app.jump_to_hex(
            ctx,
            RawTarget::SourceMain(sid),
            off,
            Some(vec![futileviewer_model::ByteSpan {
                offset: off,
                len: 16,
            }]),
        );
        app.switch_modal(ctx, None);
    }
    if let Some((_sid, tbl, rowid)) = jump_table {
        // DS-12 / GLM-05: route through select_dataset so old cursor_stack,
        // sort_specs, schema, LoadedTree/tree_root and row state are invalidated.
        app.switch_modal(ctx, None);
        app.center_tab = CenterTab::Table;
        app.select_dataset(ctx, DatasetId::new(tbl));
        app.filter_input = rowid.map(|r| format!("rowid == {r}")).unwrap_or_default();
        app.applied_filter = app.filter_input.clone();
        app.load_table_page(ctx, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v04_timeline_parses_buckets_and_filters_events() {
        let raw = serde_json::json!({
            "events": [
                {
                    "timestamp": "2026-03-01T10:00:00+08:00",
                    "source": "sms.db",
                    "category": "短信",
                    "peer": "alice",
                    "summary": "meet at noon",
                    "table": "message",
                    "rowid": 42,
                    "offset": 4096
                },
                {
                    "timestamp": "2026-03-01T12:30:00+08:00",
                    "source": "History.db",
                    "category": "Safari",
                    "peer": "https://example.com",
                    "summary": "search query"
                },
                {
                    "timestamp": "2026-03-02T09:00:00+08:00",
                    "source": "sms.db",
                    "category": "短信",
                    "peer": "bob",
                    "summary": "ok"
                }
            ]
        });
        let events = parse_timeline_events(&raw).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].day, "2026-03-02");
        assert_eq!(events[2].offset, Some(4096));
        assert_eq!(events[2].rowid, Some(42));

        let buckets = bucket_events_by_day(&events);
        assert_eq!(
            buckets,
            vec![("2026-03-01".to_string(), 2), ("2026-03-02".to_string(), 1)]
        );

        assert!(event_matches_filter(
            &events[2],
            Some("2026-03-01"),
            "sms.db",
            "短信",
            "noon"
        ));
        assert!(!event_matches_filter(
            &events[2],
            Some("2026-03-02"),
            "",
            "",
            ""
        ));
    }

    #[test]
    fn n50_timeline_handles_multibyte_and_unknown_timestamps_and_jsonl() {
        assert_eq!(extract_day_bucket("2026-03-0中"), "未知日期");
        assert_eq!(extract_day_bucket("📅2026-03-01T00:00:00Z"), "未知日期");
        assert_eq!(extract_day_bucket(""), "未知日期");
        assert_eq!(extract_day_bucket("abc"), "未知日期");
        assert_eq!(extract_day_bucket("2026-03-01T10:00:00Z"), "2026-03-01");

        assert_eq!(format_short_day("未知日期"), "未知");
        assert_eq!(format_short_day("2026-03-01"), "03-01");
        assert_eq!(format_short_day("短"), "短");
        assert_eq!(format_short_day("中文超过十个字节"), "中文超过十个字节");

        let jsonl = r#"
{"timestamp":"2026-03-01T08:00:00Z","source":"sms.db","summary":"line1"}
{"timestamp":"2026-03-0中","source":"sms.db","summary":"bad-utf8-ts"}
"#;
        let parsed = parse_timeline_text(jsonl).unwrap();
        assert_eq!(parsed.len(), 2);
        let buckets = bucket_events_by_day(&parsed);
        assert!(buckets.iter().any(|(d, _)| d == "未知日期"));
        for (day, _) in &buckets {
            let _ = format_short_day(day);
        }
        assert!(parse_timeline_text("{\"events\": [").is_err());

        // N-56: single-line JSONL event object (with/without trailing newline and UTF-8 BOM).
        let single_no_nl =
            r#"{"timestamp":"2026-03-01T08:00:00Z","source":"sms.db","summary":"one"}"#;
        assert_eq!(parse_timeline_text(single_no_nl).unwrap().len(), 1);
        let single_with_nl = format!("{single_no_nl}\n");
        assert_eq!(parse_timeline_text(&single_with_nl).unwrap().len(), 1);
        let single_bom = format!("\u{feff}{single_no_nl}\n");
        assert_eq!(parse_timeline_text(&single_bom).unwrap().len(), 1);
        let multi_bom = format!("\u{feff}{jsonl}");
        assert_eq!(parse_timeline_text(&multi_bom).unwrap().len(), 2);
        assert!(parse_timeline_text(r#"{"foo":123}"#).is_err());
    }

    #[test]
    fn n53_resolve_event_source_prevents_cross_source_jump() {
        use futileviewer_service::{Capabilities, HashState, ViewMode};
        let mk = |id: &str, path: &str, name: &str| SourceInfo {
            id: SourceId::new(id),
            path: path.to_string(),
            name: name.to_string(),
            size_bytes: 0,
            mtime_unix_ms: None,
            sha256: None,
            hash_state: HashState::Pending,
            format: "sqlite".to_string(),
            view_mode: ViewMode::MainWithWal,
            read_only: true,
            working_copy_dir: None,
            capabilities: Capabilities {
                read_only: true,
                can_write: false,
                supports_wal_views: true,
                supports_sqlcipher: true,
            },
            detection: None,
            parser_capabilities: None,
            companions: vec![],
            wal_size_bytes: None,
            sibling_dbs: vec![],
        };
        let s1 = mk("src-1", "/case/a/sms.db", "sms.db");
        let s2 = mk("src-2", "/case/b/History.db", "History.db");
        let s3 = mk("src-3", "/case/c/sms.db", "sms.db");

        let two = vec![s1.clone(), s2.clone()];
        assert_eq!(
            resolve_event_source("sms.db", &two, Some(&s1.id)),
            SourceMatch::Active(s1.id.clone())
        );
        assert_eq!(
            resolve_event_source("History.db", &two, Some(&s1.id)),
            SourceMatch::OtherOpen(s2.id.clone())
        );
        assert_eq!(
            resolve_event_source("notes.db", &two, Some(&s1.id)),
            SourceMatch::Unmatched("notes.db".to_string())
        );
        assert_eq!(
            resolve_event_source("", &two, Some(&s1.id)),
            SourceMatch::Ambiguous
        );
        assert_eq!(
            resolve_event_source("", std::slice::from_ref(&s1), Some(&s1.id)),
            SourceMatch::Active(s1.id.clone())
        );

        let dup = vec![s1.clone(), s3.clone()];
        assert_eq!(
            resolve_event_source("sms.db", &dup, Some(&s1.id)),
            SourceMatch::Ambiguous
        );
        assert_eq!(
            resolve_event_source("/case/c/sms.db", &dup, Some(&s1.id)),
            SourceMatch::OtherOpen(s3.id.clone())
        );
    }

    #[test]
    fn v04_timeline_csv_jsonl_export_and_formula_neutralization() {
        let ev = TimelineEvent {
            timestamp: "2026-04-01T10:00:00Z".to_string(),
            day: "2026-04-01".to_string(),
            raw_ts: Some(1_775_037_600.0),
            sort_key_secs: Some(1_775_037_600.0),
            search_haystack: "2026-04-01t10:00:00z\0sms.db\0msg\0alice\0=cmd".to_string(),
            source: "sms.db".to_string(),
            category: "msg".to_string(),
            peer: "alice".to_string(),
            summary: "=cmd|'/c calc'!A0, \"quoted\"".to_string(),
            meta: String::new(),
            table: Some("messages".to_string()),
            rowid: Some(7),
            offset: Some(8192),
        };
        let csv = format_timeline_csv(&[&ev]);
        assert!(csv.starts_with('\u{feff}'));
        assert!(csv.contains("\"'=cmd|'/c calc'!A0, \"\"quoted\"\"\""));
        assert!(csv.contains(",7,8192\r\n"));

        let jsonl = format_timeline_jsonl(&[&ev]);
        let parsed: Value = serde_json::from_str(jsonl.trim()).unwrap();
        assert_eq!(parsed["rowid"], 7);
        assert_eq!(parsed["offset"], 8192);
        assert_eq!(parsed["source"], "sms.db");
    }

    #[test]
    fn k09_timeline_sorts_mixed_timezones_chronologically_and_unknown_last() {
        let raw = serde_json::json!({
            "events": [
                {"timestamp": "2026-03-01T01:00:00+08:00", "summary": "earlier-utc8"},
                {"timestamp": "not-a-timestamp", "summary": "unknown"},
                {"timestamp": "2026-02-28T20:00:00Z", "summary": "later-utc"}
            ]
        });
        let events = parse_timeline_events(&raw).unwrap();
        let order: Vec<&str> = events.iter().map(|e| e.summary.as_str()).collect();
        assert_eq!(order, vec!["later-utc", "earlier-utc8", "unknown"]);
    }

    #[test]
    fn v04_timeline_headless_ui_renders_with_zoom_and_aliases() {
        let ctx = egui::Context::default();
        let mut app = FutileViewerApp::new_headless_for_test();
        app.aliases
            .insert("sms.db".to_string(), "短信库".to_string());
        app.timeline_events = parse_timeline_events(&serde_json::json!({
            "events": [
                {"timestamp": "2026-04-01T10:00:00Z", "source": "sms.db", "category": "短信", "summary": "hello"},
                {"timestamp": "2026-04-02T11:00:00Z", "source": "History.db", "category": "Web", "summary": "visit"},
                {"timestamp": "2026-04-03T12:00:00Z", "source": "sms.db", "category": "短信", "summary": "bye"}
            ]
        }))
        .unwrap();
        app.timeline_range_start = 1;
        app.timeline_range_end = 2;

        let raw_input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 600.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw_input, |ui| {
            render_timeline_modal(&ctx, ui, &mut app);
        });
        out.textures_delta.clear();
        assert_eq!(app.timeline_range_start, 1);
        assert_eq!(app.timeline_range_end, 2);

        // Also verify empty state renders cleanly without panicking.
        app.timeline_events.clear();
        let raw_input_empty = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 600.0))),
            ..Default::default()
        };
        let mut out_empty = ctx.run_ui(raw_input_empty, |ui| {
            render_timeline_modal(&ctx, ui, &mut app);
        });
        out_empty.textures_delta.clear();
    }

    #[test]
    fn ds11_timeline_truncates_above_50000_events_with_flag() {
        let huge = Value::Array(
            (0..MAX_TIMELINE_EVENTS + 1)
                .map(|i| {
                    serde_json::json!({
                        "raw_ts": 1_700_000_000.0 + i as f64,
                        "summary": "evt"
                    })
                })
                .collect(),
        );
        let parsed = parse_timeline_events_with_truncation(&huge).unwrap();
        assert_eq!(parsed.events.len(), MAX_TIMELINE_EVENTS);
        assert!(parsed.truncated);

        // JSONL early stop: do not parse/materialize lines beyond the cap.
        let jsonl = "{\"raw_ts\":1700000001,\"summary\":\"a\"}\n\
{\"raw_ts\":1700000002,\"summary\":\"b\"}\n\
{this line is intentionally invalid but must never be parsed}\n";
        let capped = parse_jsonl_with_cap(jsonl, 2).unwrap();
        assert_eq!(capped.events.len(), 2);
        assert!(capped.truncated);
        let exact = parse_jsonl_with_cap(
            "{\"raw_ts\":1700000001,\"summary\":\"a\"}\n{\"raw_ts\":1700000002,\"summary\":\"b\"}\n",
            2,
        )
        .unwrap();
        assert_eq!(exact.events.len(), 2);
        assert!(!exact.truncated);
    }

    #[test]
    fn glm36_timeline_parses_space_and_zoneless_iso_and_filters_bad_raw_ts_units() {
        let expected = parse_rfc3339_unix_secs("2026-03-01T10:00:00Z").unwrap();
        assert_eq!(
            parse_rfc3339_unix_secs("2026-03-01 10:00:00").unwrap(),
            expected
        );
        assert_eq!(
            parse_rfc3339_unix_secs("2026-03-01T10:00").unwrap(),
            expected
        );
        assert_eq!(
            parse_rfc3339_unix_secs("2026-03-01 18:00:00+0800").unwrap(),
            expected
        );
        assert_eq!(
            parse_rfc3339_unix_secs("2026-03-01T18:00:00+08:00").unwrap(),
            expected
        );
        assert!(parse_rfc3339_unix_secs("2026-02-30T10:00:00Z").is_none());
        assert!(parse_rfc3339_unix_secs("not-a-timestamp").is_none());

        // raw_ts in milliseconds must be rejected so sorting falls back to parsed timestamp.
        let raw = serde_json::json!({
            "events": [
                {"timestamp": "2026-03-01T10:00:00Z", "raw_ts": 1_775_037_600_000.0, "summary": "ms-raw"},
                {"timestamp": "2026-03-01T09:00:00Z", "raw_ts": 1_775_034_000, "summary": "sec-raw"}
            ]
        });
        let events = parse_timeline_events(&raw).unwrap();
        assert_eq!(events[0].summary, "sec-raw");
        let ms_event = events.iter().find(|e| e.summary == "ms-raw").unwrap();
        assert!(ms_event.raw_ts.is_none());
        assert!(ms_event.sort_key_secs.is_some());
    }
}
