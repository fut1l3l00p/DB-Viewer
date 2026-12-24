//! Pure-Rust SQLite deleted/unallocated record carving engine.
//!
//! Scans strictly read-only across:
//! - Leaf Table B-Tree (`0x0d`) unallocated gaps between cell pointers and cell content
//! - Intra-page freeblock chains
//! - Database freelist trunk and leaf pages
//! - Companion `-wal` **superseded historical frames** only (frames whose `page_number`
//!   was later overwritten by a newer WAL frame — live latest WAL frames are never
//!   misclassified as deleted)
//!
//! Extracts printable UTF-8 (including CJK) and ASCII runs, and returns explicit
//! coverage and truncation metadata via [`RecoveryReport`]. Superseded WAL leaf
//! table pages are additionally decoded into structured SQLite records.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use futileviewer_model::{DeletedStatus, PageAccess};
use futileviewer_service::{ServiceError, ViewMode};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::page::{read_sqlite_varint, SqlitePageReader};
use crate::PageTableMap;

/// Maximum number of characters shown in a recovered fragment preview.
const FRAGMENT_PREVIEW_CHARS: usize = 160;
/// Safe maximum length for text values decoded from recovered records so
/// keyword filtering can match beyond the old 240-character cutoff without
/// allowing unbounded memory growth.
const RECOVERED_TEXT_MAX_CHARS: usize = 8192;
/// Hard cap on intact-cell candidates collected for a single trailing-chain search.
const MAX_INTACT_CHAIN_CANDIDATES: usize = 4096;
/// Hard cap on dynamic-programming transitions for a single trailing-chain search.
const MAX_INTACT_CHAIN_DP_OPS: usize = 16_384;

/// A carved fragment from SQLite unallocated space, freeblocks, freelist, or superseded WAL frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RecoveredFragment {
    pub page_number: u32,
    pub file_offset: u64,
    pub len: u32,
    pub status: DeletedStatus,
    pub region_kind: String,
    pub text_preview: String,
    pub raw_hex: String,
    #[serde(default)]
    pub table_name: Option<String>,
    #[serde(default)]
    pub wal_frame_index: Option<u32>,
}

/// One decoded column value of a structured recovered SQLite record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RecoveredRecordField {
    pub name: String,
    pub value: String,
}

/// A structured SQLite record decoded from a superseded WAL leaf table page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RecoveredRecord {
    pub page_number: u32,
    pub wal_frame_index: Option<u32>,
    pub file_offset: u64,
    pub table_name: Option<String>,
    pub rowid: i64,
    pub region_kind: String,
    pub fields: Vec<RecoveredRecordField>,
}

/// Structured deleted-record recovery result with explicit coverage and truncation stats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RecoveryReport {
    pub pages_scanned: u32,
    pub total_pages: u64,
    pub freelist_trunks_scanned: u32,
    pub freelist_leaves_scanned: u32,
    pub wal_frames_total: u32,
    pub wal_frames_scanned: u32,
    pub wal_old_frames_scanned: u32,
    pub wal_truncated: bool,
    pub truncated_pages: bool,
    pub truncated_results: bool,
    /// Whether structured record recovery hit `max_results` (or stopped early
    /// because both fragments and records were at budget).
    #[serde(default)]
    pub records_truncated: bool,
    pub fragments: Vec<RecoveredFragment>,
    #[serde(default)]
    pub records: Vec<RecoveredRecord>,
}

fn to_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take * 2);
    for &b in &bytes[..take] {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_printable_char(c: char) -> bool {
    if c.is_ascii() {
        (0x20..=0x7e).contains(&(c as u32)) || c == '\t'
    } else {
        !c.is_control() && c != '\u{FFFD}'
    }
}

/// Decode one valid UTF-8 character starting at `slice[pos]` if it is printable.
fn next_printable_utf8(slice: &[u8], pos: usize) -> Option<(char, usize)> {
    let b0 = *slice.get(pos)?;
    if b0 < 0x80 {
        let c = b0 as char;
        return is_printable_char(c).then_some((c, 1));
    }
    let width = if (b0 & 0xE0) == 0xC0 {
        2
    } else if (b0 & 0xF0) == 0xE0 {
        3
    } else if (b0 & 0xF8) == 0xF0 {
        4
    } else {
        return None;
    };
    let end = pos.checked_add(width)?;
    if end > slice.len() {
        return None;
    }
    let s = std::str::from_utf8(&slice[pos..end]).ok()?;
    let c = s.chars().next()?;
    is_printable_char(c).then_some((c, width))
}

fn normalize_query(query: Option<&str>) -> Option<String> {
    query
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_lowercase)
}

fn matches_case_insensitive(haystack: &str, query_lower: &str) -> bool {
    haystack.to_lowercase().contains(query_lower)
}

/// Find the character index in `text` where `query_lower` first matches.
fn find_query_match_char_index(text: &str, query_lower: &str) -> Option<usize> {
    if query_lower.is_empty() {
        return None;
    }
    let query_chars: Vec<char> = query_lower.chars().flat_map(char::to_lowercase).collect();
    if query_chars.is_empty() {
        return None;
    }
    let mut lowered: Vec<char> = Vec::new();
    let mut lower_to_orig: Vec<usize> = Vec::new();
    for (idx, ch) in text.chars().enumerate() {
        for lc in ch.to_lowercase() {
            lowered.push(lc);
            lower_to_orig.push(idx);
        }
    }
    lowered
        .windows(query_chars.len())
        .position(|window| window == query_chars.as_slice())
        .and_then(|pos| lower_to_orig.get(pos).copied())
}

/// Build a bounded fragment preview. When a query matches past the preview
/// window, center the window around the matched substring and add `...`
/// prefix/suffix markers so callers always see the match.
fn build_fragment_preview(text: &str, query_lower: Option<&str>) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= FRAGMENT_PREVIEW_CHARS {
        return text.to_string();
    }
    let match_start = query_lower.and_then(|q| find_query_match_char_index(text, q));
    let window_start = match match_start {
        Some(start) if start >= FRAGMENT_PREVIEW_CHARS => {
            let match_len = query_lower
                .map(|q| q.chars().flat_map(char::to_lowercase).count())
                .unwrap_or(0);
            let before =
                FRAGMENT_PREVIEW_CHARS.saturating_sub(match_len.min(FRAGMENT_PREVIEW_CHARS)) / 2;
            start.saturating_sub(before)
        }
        Some(start)
            if start + query_lower.map_or(0, |q| q.chars().count()) > FRAGMENT_PREVIEW_CHARS =>
        {
            let match_len = query_lower
                .map(|q| q.chars().flat_map(char::to_lowercase).count())
                .unwrap_or(0);
            let before =
                FRAGMENT_PREVIEW_CHARS.saturating_sub(match_len.min(FRAGMENT_PREVIEW_CHARS)) / 2;
            start.saturating_sub(before)
        }
        _ => 0,
    };
    let window_end = window_start
        .saturating_add(FRAGMENT_PREVIEW_CHARS)
        .min(chars.len());
    let mut preview = String::new();
    if window_start > 0 {
        preview.push_str("...");
    }
    preview.extend(&chars[window_start..window_end]);
    if window_end < chars.len() {
        preview.push_str("...");
    }
    preview
}

/// Extract printable UTF-8 (including CJK) / ASCII runs (>= 4 bytes) from an unallocated slice.
/// Sets `*truncated_results = true` ONLY when an additional qualifying fragment is found
/// after `out` has already reached `max_total`.
#[allow(clippy::too_many_arguments)]
fn carve_printable_runs(
    slice: &[u8],
    base_offset: u64,
    page_number: u32,
    status: DeletedStatus,
    region_kind: &str,
    out: &mut Vec<RecoveredFragment>,
    max_total: usize,
    truncated_results: &mut bool,
    table_name: Option<&str>,
    wal_frame_index: Option<u32>,
    query_lower: Option<&str>,
) {
    if *truncated_results {
        return;
    }
    let mut i = 0usize;
    while i < slice.len() {
        let Some((_, step)) = next_printable_utf8(slice, i) else {
            i += 1;
            continue;
        };
        let start = i;
        i += step;
        while i < slice.len() {
            match next_printable_utf8(slice, i) {
                Some((_, next_step)) => i += next_step,
                None => break,
            }
        }
        let run = &slice[start..i];
        if run.len() >= 4 {
            if let Ok(raw_text) = std::str::from_utf8(run) {
                let text = raw_text.trim();
                let char_count = text.chars().count();
                if text.len() >= 4 && char_count >= 2 {
                    if let Some(query_lower) = query_lower {
                        let text_match = matches_case_insensitive(text, query_lower);
                        let table_match = table_name
                            .is_some_and(|name| matches_case_insensitive(name, query_lower));
                        if !text_match && !table_match {
                            continue;
                        }
                    }
                    if out.len() >= max_total {
                        *truncated_results = true;
                        return;
                    }
                    out.push(RecoveredFragment {
                        page_number,
                        file_offset: base_offset + start as u64,
                        len: run.len() as u32,
                        status,
                        region_kind: region_kind.to_string(),
                        text_preview: build_fragment_preview(text, query_lower),
                        raw_hex: to_hex_preview(run, 32),
                        table_name: table_name.map(str::to_string),
                        wal_frame_index,
                    });
                }
            }
        }
    }
}

fn collect_freelist_pages(
    reader: &SqlitePageReader,
    first_trunk: u32,
    max_pages: u32,
) -> (HashSet<u32>, HashSet<u32>) {
    let mut trunks = HashSet::new();
    let mut leaves = HashSet::new();
    let mut cur = first_trunk;
    let mut hops = 0u32;
    let total_db_pages = reader.header().page_count.min(u64::from(u32::MAX)) as u32;
    while cur > 0 && cur <= total_db_pages && hops < max_pages && trunks.insert(cur) {
        hops += 1;
        let Ok(page) = reader.read_page(cur) else {
            break;
        };
        let raw = &page.raw_bytes;
        if raw.len() < 8 {
            break;
        }
        let next_trunk = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let leaf_count = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        let max_entries = (raw.len().saturating_sub(8)) / 4;
        for idx in 0..leaf_count.min(max_entries) {
            let off = 8 + idx * 4;
            let leaf_no = u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
            if leaf_no > 0 && leaf_no <= total_db_pages {
                leaves.insert(leaf_no);
            }
        }
        cur = next_trunk;
    }
    (trunks, leaves)
}

/// SQLite WAL cumulative checksum update over an 8-byte-aligned slice.
pub(crate) fn wal_checksum_step(
    data: &[u8],
    big_endian: bool,
    mut s0: u32,
    mut s1: u32,
) -> (u32, u32) {
    for chunk in data.as_chunks::<8>().0 {
        let w0 = if big_endian {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let w1 = if big_endian {
            u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        } else {
            u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        };
        s0 = s0.wrapping_add(w0).wrapping_add(s1);
        s1 = s1.wrapping_add(w1).wrapping_add(s0);
    }
    (s0, s1)
}

/// Compute the number of payload bytes stored locally in a SQLite table leaf page.
pub(crate) fn sqlite_local_payload_len(total: usize, usable: usize) -> usize {
    if usable < 35 {
        return total.min(usable);
    }
    let max_local = usable - 35;
    if total <= max_local {
        return total;
    }
    let min_local = ((usable.saturating_sub(12)) * 32 / 255).saturating_sub(23);
    let denom = usable.saturating_sub(4).max(1);
    let surplus = min_local + (total.saturating_sub(min_local) % denom);
    if surplus <= max_local {
        surplus
    } else {
        min_local
    }
}

/// Byte length of the payload occupied by a SQLite serial type.
pub(crate) fn serial_type_len(serial: u64) -> Option<usize> {
    match serial {
        0 | 8 | 9 | 10 | 11 => Some(0),
        1 => Some(1),
        2 => Some(2),
        3 => Some(3),
        4 => Some(4),
        5 => Some(6),
        6 => Some(8),
        7 => Some(8),
        n if n >= 12 => {
            let bytes = if n % 2 == 0 {
                (n - 12) / 2
            } else {
                (n - 13) / 2
            };
            Some(usize::try_from(bytes).unwrap_or(usize::MAX))
        }
        _ => None,
    }
}

pub(crate) fn be_signed_bytes(bytes: &[u8]) -> i64 {
    let mut value: i64 = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        -1
    } else {
        0
    };
    for &byte in bytes {
        value = (value << 8) | i64::from(byte);
    }
    value
}

fn decode_serial_value(serial: u64, bytes: &[u8]) -> String {
    match serial {
        0 | 10 | 11 => "NULL".to_string(),
        1..=6 => be_signed_bytes(bytes).to_string(),
        7 => {
            if bytes.len() == 8 {
                f64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ])
                .to_string()
            } else {
                "[overflow]".to_string()
            }
        }
        8 => "0".to_string(),
        9 => "1".to_string(),
        n if n >= 12 && n % 2 == 0 => {
            format!("BLOB({} bytes): {}", bytes.len(), to_hex_preview(bytes, 16))
        }
        _ => {
            let text = String::from_utf8_lossy(bytes);
            text.chars().take(RECOVERED_TEXT_MAX_CHARS).collect()
        }
    }
}

fn decode_record_fields(
    payload: &[u8],
    rowid: i64,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
) -> Option<Vec<RecoveredRecordField>> {
    let (header_size_u64, header_varint_len) = read_sqlite_varint(payload)?;
    let header_size = usize::try_from(header_size_u64).unwrap_or(payload.len());
    let header_limit = header_size.min(payload.len());
    let mut pos = header_varint_len;
    let mut serial_types = Vec::new();
    while pos < header_limit {
        let Some((serial, consumed)) = read_sqlite_varint(&payload[pos..header_limit]) else {
            break;
        };
        serial_types.push(serial);
        pos += consumed;
    }
    let mut cursor = header_size;
    let mut fields = Vec::with_capacity(serial_types.len());
    for (idx, serial) in serial_types.into_iter().enumerate() {
        let name = column_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("col_{idx}"));
        let len = serial_type_len(serial);
        let mut value = match len {
            Some(len) => {
                if cursor
                    .checked_add(len)
                    .is_none_or(|end| end > payload.len())
                {
                    "[overflow]".to_string()
                } else {
                    decode_serial_value(serial, &payload[cursor..cursor + len])
                }
            }
            None => "NULL".to_string(),
        };
        if let Some(len) = len {
            cursor = cursor.saturating_add(len);
        }
        if value == "NULL" && pk_columns.is_some_and(|columns| columns.contains(&idx)) {
            value = rowid.to_string();
        }
        fields.push(RecoveredRecordField { name, value });
    }
    Some(fields)
}

/// Structured fields carved from a single freeblock inside a mapped user table
/// leaf page. `rowid == -1` marks a cell whose leading header bytes were
/// overwritten by the freeblock chain header.
#[derive(Debug)]
struct CarvedFreeblockRecord {
    file_offset: u64,
    rowid: i64,
    fields: Vec<RecoveredRecordField>,
}

/// Heuristic/carved text must be valid UTF-8 without NUL or illegal control
/// characters (only `\t`, `\n`, and `\r` are tolerated) so cross-row
/// concatenated garbage is rejected.
fn is_clean_carved_text(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.chars()
        .all(|ch| matches!(ch, '\t' | '\n' | '\r') || !ch.is_control())
}

/// Non-zero finite IEEE-754 big-endian REAL value check used for `non_trivial`.
fn non_zero_finite_real(bytes: &[u8]) -> bool {
    if bytes.len() != 8 {
        return false;
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    let value = f64::from_be_bytes(raw);
    value.is_finite() && value != 0.0
}

/// Decode fields from an intact SQLite record payload with strict validation:
/// header size must match, serial type count must equal the schema column
/// count, all value lengths must consume the payload exactly, text must be
/// valid UTF-8 without NUL/illegal control chars, and at least one non-trivial
/// value must be present.
fn decode_record_fields_strict(
    payload: &[u8],
    rowid: i64,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
) -> Option<Vec<RecoveredRecordField>> {
    if column_names.is_empty() {
        return None;
    }
    let (header_size_u64, header_varint_len) = read_sqlite_varint(payload)?;
    let header_size = usize::try_from(header_size_u64).ok()?;
    if header_size < header_varint_len || header_size > payload.len() {
        return None;
    }
    let mut pos = header_varint_len;
    let mut serials = Vec::with_capacity(column_names.len());
    while pos < header_size {
        let (serial, consumed) = read_sqlite_varint(&payload[pos..header_size])?;
        serials.push(serial);
        pos = pos.checked_add(consumed)?;
        if serials.len() > column_names.len() {
            return None;
        }
    }
    if pos != header_size || serials.len() != column_names.len() {
        return None;
    }
    let mut cursor = header_size;
    let mut fields = Vec::with_capacity(column_names.len());
    let mut non_trivial = false;
    for (idx, serial) in serials.into_iter().enumerate() {
        if serial == 10 || serial == 11 {
            return None;
        }
        let len = serial_type_len(serial)?;
        let end = cursor.checked_add(len)?;
        if end > payload.len() {
            return None;
        }
        let bytes = &payload[cursor..end];
        cursor = end;
        let mut value = decode_serial_value(serial, bytes);
        if serial >= 13 && serial % 2 == 1 {
            if !is_clean_carved_text(bytes) {
                return None;
            }
            let text = std::str::from_utf8(bytes).ok()?;
            if text
                .chars()
                .any(|ch| !ch.is_control() && !ch.is_whitespace())
            {
                non_trivial = true;
            }
        } else if serial >= 12 && serial % 2 == 0 {
            if !bytes.is_empty() {
                non_trivial = true;
            }
        } else if serial == 7 {
            if non_zero_finite_real(bytes) {
                non_trivial = true;
            }
        } else if matches!(serial, 1..=6) {
            if be_signed_bytes(bytes) != 0 {
                non_trivial = true;
            }
        } else if serial == 8 || serial == 9 {
            non_trivial = true;
        }
        if value == "NULL" && pk_columns.is_some_and(|cols| cols.contains(&idx)) {
            value = rowid.to_string();
        }
        fields.push(RecoveredRecordField {
            name: column_names[idx].clone(),
            value,
        });
    }
    if cursor != payload.len() || !non_trivial {
        return None;
    }
    Some(fields)
}

/// Attempt to parse a strict, exact, non-overflow SQLite table leaf cell
/// starting at `start` in `data`. Returns the exclusive end offset of the cell
/// and its decoded record.
fn parse_intact_cell_at(
    data: &[u8],
    start: usize,
    base_file_offset: u64,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
    usable_page_size: usize,
) -> Option<(usize, CarvedFreeblockRecord)> {
    if column_names.is_empty() || start >= data.len() {
        return None;
    }
    let slice = data.get(start..)?;
    let (payload_size, n1) = read_sqlite_varint(slice)?;
    let total_payload = usize::try_from(payload_size).ok()?;
    if total_payload == 0 {
        return None;
    }
    // Intact freeblock/gap carving only handles non-overflow local payloads.
    let max_local_payload = if usable_page_size >= 35 {
        usable_page_size - 35
    } else {
        slice.len()
    };
    if total_payload > max_local_payload {
        return None;
    }
    let rowid_slice = slice.get(n1..)?;
    let (rowid_u64, n2) = read_sqlite_varint(rowid_slice)?;
    let rowid = i64::try_from(rowid_u64).ok()?;
    if rowid <= 0 {
        return None;
    }
    let payload_start = n1.checked_add(n2)?;
    let payload_end = payload_start.checked_add(total_payload)?;
    if payload_end > slice.len() {
        return None;
    }
    let fields = decode_record_fields_strict(
        &slice[payload_start..payload_end],
        rowid,
        column_names,
        pk_columns,
    )?;
    let end = start.checked_add(payload_end)?;
    let file_offset = base_file_offset.checked_add(start as u64)?;
    Some((
        end,
        CarvedFreeblockRecord {
            file_offset,
            rowid,
            fields,
        },
    ))
}

/// Carve one or more overwritten-head cells from `slice`, where `slice` begins
/// immediately after a 4-byte freeblock header located at `header_offset`.
///
/// Each embedded stale freeblock header `[next: u16, len: u16]` at slice offset
/// `b` satisfies `len == slice.len() - b`, which is used to partition merged
/// blocks into exact per-cell segments without recursion.
fn carve_overwritten_block(
    slice: &[u8],
    header_offset: u64,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
    cancel: Option<&AtomicBool>,
) -> Vec<CarvedFreeblockRecord> {
    let len = slice.len();
    if len == 0 || column_names.is_empty() || is_cancelled(cancel) {
        return Vec::new();
    }
    let mut markers = Vec::new();
    if len >= 5 {
        for b in 1..=(len - 5) {
            if b % 256 == 0 && is_cancelled(cancel) {
                return Vec::new();
            }
            let remaining = len - b;
            if remaining > u16::MAX as usize {
                continue;
            }
            let marker_len = u16::from_be_bytes([slice[b + 2], slice[b + 3]]) as usize;
            if marker_len == remaining {
                markers.push(b);
            }
        }
    }
    let build_records = |chain: &[(usize, usize)]| -> Vec<CarvedFreeblockRecord> {
        let mut records = Vec::with_capacity(chain.len());
        for &(tail_start, tail_end) in chain {
            let Some(fields) = parse_overwritten_freeblock_record(
                &slice[tail_start..tail_end],
                column_names,
                pk_columns,
            ) else {
                return Vec::new();
            };
            records.push(CarvedFreeblockRecord {
                file_offset: header_offset.saturating_add(tail_start as u64),
                rowid: -1,
                fields,
            });
        }
        records
    };
    // Fast path: every detected marker is a real cell boundary.
    let mut all_segments = Vec::with_capacity(markers.len() + 1);
    let mut start = 0usize;
    let mut all_markers_valid = true;
    for &b in &markers {
        if b <= start || b + 4 >= len {
            all_markers_valid = false;
            break;
        }
        all_segments.push((start, b));
        start = b + 4;
    }
    if all_markers_valid && start < len {
        all_segments.push((start, len));
    } else if markers.is_empty() {
        all_segments.push((0, len));
    } else {
        all_markers_valid = false;
    }
    if all_markers_valid {
        let records = build_records(&all_segments);
        if !records.is_empty() {
            return records;
        }
    }
    // Fallback: bounded iterative DP that may skip false-positive markers.
    const MAX_SEGMENT_ATTEMPTS: usize = 4096;
    let mut states: Vec<usize> = std::iter::once(0)
        .chain(
            markers
                .iter()
                .copied()
                .filter(|&b| b + 4 < len)
                .map(|b| b + 4),
        )
        .collect();
    states.sort_unstable();
    states.dedup();
    let mut best: HashMap<usize, Option<Vec<(usize, usize)>>> = HashMap::new();
    let mut attempts = 0usize;
    for &s in states.iter().rev() {
        if is_cancelled(cancel) {
            return Vec::new();
        }
        let mut ends: Vec<usize> = markers
            .iter()
            .copied()
            .filter(|&b| b > s && b + 4 < len)
            .collect();
        ends.push(len);
        let mut result = None;
        for end in ends {
            if attempts >= MAX_SEGMENT_ATTEMPTS {
                break;
            }
            if end <= s {
                continue;
            }
            attempts = attempts.saturating_add(1);
            if parse_overwritten_freeblock_record(&slice[s..end], column_names, pk_columns)
                .is_none()
            {
                continue;
            }
            if end == len {
                result = Some(vec![(s, end)]);
                break;
            }
            if let Some(Some(rest)) = best.get(&(end + 4)) {
                let mut chain = Vec::with_capacity(rest.len().saturating_add(1));
                chain.push((s, end));
                chain.extend_from_slice(rest);
                result = Some(chain);
                break;
            }
        }
        best.insert(s, result);
    }
    let Some(chain) = best.get(&0).cloned().flatten() else {
        return Vec::new();
    };
    build_records(&chain)
}

/// Greedily carve non-overlapping structured cells from an unallocated region.
/// Handles both intact table leaf cells (with real rowid) and cells whose
/// leading 4 bytes were overwritten by stale freeblock headers absorbed into
/// the unallocated gap.
fn carve_intact_region_cells(
    data: &[u8],
    base_file_offset: u64,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
    usable_page_size: usize,
    cancel: Option<&AtomicBool>,
) -> Vec<CarvedFreeblockRecord> {
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let mut spans: Vec<(usize, usize, Vec<CarvedFreeblockRecord>)> = Vec::new();
    // Pass 1: intact cells always win over stale-header heuristics.
    let mut pos = 0usize;
    while pos < data.len() {
        if is_cancelled(cancel) {
            return Vec::new();
        }
        let mut found = None;
        for start in pos..data.len() {
            if is_cancelled(cancel) {
                return Vec::new();
            }
            if let Some((end, record)) = parse_intact_cell_at(
                data,
                start,
                base_file_offset,
                column_names,
                pk_columns,
                usable_page_size,
            ) {
                found = Some((start, end, record));
                break;
            }
        }
        let Some((start, end, record)) = found else {
            break;
        };
        spans.push((start, end, vec![record]));
        pos = end.max(start.saturating_add(1));
    }
    let intact_spans: Vec<(usize, usize)> =
        spans.iter().map(|(start, end, _)| (*start, *end)).collect();
    // Pass 2: stale freeblock headers absorbed into the gap, skipping any
    // candidate that overlaps an intact cell.
    let mut block_pos = 0usize;
    while block_pos < data.len() {
        if is_cancelled(cancel) {
            return Vec::new();
        }
        let mut found = None;
        for start in block_pos..data.len() {
            if is_cancelled(cancel) {
                return Vec::new();
            }
            if intact_spans
                .iter()
                .any(|(span_start, span_end)| start >= *span_start && start < *span_end)
            {
                continue;
            }
            if start + 8 > data.len() {
                break;
            }
            let block_len = u16::from_be_bytes([data[start + 2], data[start + 3]]) as usize;
            if block_len < 5 {
                continue;
            }
            let Some(block_end) = start.checked_add(block_len) else {
                continue;
            };
            if block_end > data.len() {
                continue;
            }
            if intact_spans
                .iter()
                .any(|(span_start, span_end)| start < *span_end && block_end > *span_start)
            {
                continue;
            }
            let block_records = carve_overwritten_block(
                &data[start + 4..block_end],
                base_file_offset.saturating_add(start as u64),
                column_names,
                pk_columns,
                cancel,
            );
            if !block_records.is_empty() {
                found = Some((start, block_end, block_records));
                break;
            }
        }
        let Some((start, block_end, carved)) = found else {
            break;
        };
        spans.push((start, block_end, carved));
        block_pos = block_end.max(start.saturating_add(1));
    }
    spans.sort_by_key(|(start, _, _)| *start);
    spans
        .into_iter()
        .flat_map(|(_, _, records)| records)
        .collect()
}

/// Find the longest non-overlapping chain of intact cells covering a suffix of
/// `data` ending exactly at `data.len()`. Returns the first byte offset of the
/// intact suffix (or `data.len()` when no chain exists) and the carved records
/// in ascending offset order.
fn find_intact_trailing_chain(
    data: &[u8],
    base_file_offset: u64,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
    usable_page_size: usize,
    cancel: Option<&AtomicBool>,
) -> (usize, Vec<CarvedFreeblockRecord>) {
    let len = data.len();
    if len == 0 {
        return (0, Vec::new());
    }
    if is_cancelled(cancel) {
        return (len, Vec::new());
    }
    let mut candidates: Vec<(usize, usize, CarvedFreeblockRecord)> = Vec::new();
    let mut candidates_by_start: HashMap<usize, Vec<usize>> = HashMap::new();
    for start in 0..len {
        if start % 256 == 0 && is_cancelled(cancel) {
            return (len, Vec::new());
        }
        if candidates.len() >= MAX_INTACT_CHAIN_CANDIDATES {
            break;
        }
        if let Some((end, record)) = parse_intact_cell_at(
            data,
            start,
            base_file_offset,
            column_names,
            pk_columns,
            usable_page_size,
        ) {
            if end > start && end <= len {
                let idx = candidates.len();
                candidates.push((start, end, record));
                candidates_by_start.entry(start).or_default().push(idx);
            }
        }
    }
    if candidates.is_empty() {
        return (len, Vec::new());
    }
    // chains[pos] holds candidate indices covering data[pos..len] exactly.
    let mut chains: Vec<Option<Vec<usize>>> = vec![None; len + 1];
    chains[len] = Some(Vec::new());
    let mut dp_ops = 0usize;
    'dp: for pos in (0..len).rev() {
        if pos % 256 == 0 && is_cancelled(cancel) {
            return (len, Vec::new());
        }
        let Some(indices) = candidates_by_start.get(&pos) else {
            continue;
        };
        let mut best: Option<(usize, Vec<usize>)> = None;
        for &idx in indices {
            if dp_ops >= MAX_INTACT_CHAIN_DP_OPS {
                break 'dp;
            }
            let (start, end, _) = candidates[idx];
            if start != pos || end <= pos || end > len {
                continue;
            }
            dp_ops = dp_ops.saturating_add(1);
            let Some(rest) = chains[end].as_ref() else {
                continue;
            };
            let score = rest.len().saturating_add(1);
            if best
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                let mut chain = Vec::with_capacity(score);
                chain.push(idx);
                chain.extend_from_slice(rest);
                best = Some((score, chain));
            }
        }
        if let Some((_, chain)) = best {
            chains[pos] = Some(chain);
        }
    }
    let Some(first_intact_start) = (0..len).find(|&pos| chains[pos].is_some()) else {
        return (len, Vec::new());
    };
    let selected: HashSet<usize> = chains[first_intact_start]
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let records = candidates
        .into_iter()
        .enumerate()
        .filter_map(|(idx, (_, _, record))| selected.contains(&idx).then_some(record))
        .collect();
    (first_intact_start, records)
}

/// Build full field list for a recovered record suffix where the leading
/// `lost_cols` columns were overwritten by the freeblock header.
fn decode_suffix_fields(
    serials: &[u64],
    body: &[u8],
    lost_cols: usize,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
) -> Option<Vec<RecoveredRecordField>> {
    if column_names.is_empty() || lost_cols + serials.len() != column_names.len() {
        return None;
    }
    if serials.is_empty() {
        return None;
    }
    let mut fields = Vec::with_capacity(column_names.len());
    for name in column_names.iter().take(lost_cols) {
        fields.push(RecoveredRecordField {
            name: name.clone(),
            value: "<overwritten>".to_string(),
        });
    }
    let mut cursor = 0usize;
    let mut non_trivial = false;
    for (offset, &serial) in serials.iter().enumerate() {
        if serial == 10 || serial == 11 {
            return None;
        }
        let len = serial_type_len(serial)?;
        let end = cursor.checked_add(len)?;
        if end > body.len() {
            return None;
        }
        let bytes = &body[cursor..end];
        cursor = end;
        let col_idx = lost_cols + offset;
        let mut value = decode_serial_value(serial, bytes);
        if serial >= 13 && serial % 2 == 1 {
            if !is_clean_carved_text(bytes) {
                return None;
            }
            let text = std::str::from_utf8(bytes).ok()?;
            if text
                .chars()
                .any(|ch| !ch.is_control() && !ch.is_whitespace())
            {
                non_trivial = true;
            }
        } else if serial >= 12 && serial % 2 == 0 {
            if !bytes.is_empty() {
                non_trivial = true;
            }
        } else if serial == 7 {
            if non_zero_finite_real(bytes) {
                non_trivial = true;
            }
        } else if matches!(serial, 1..=6) {
            if be_signed_bytes(bytes) != 0 {
                non_trivial = true;
            }
        } else if serial == 8 || serial == 9 {
            non_trivial = true;
        }
        if value == "NULL" && pk_columns.is_some_and(|cols| cols.contains(&col_idx)) {
            value = "<overwritten>".to_string();
        }
        fields.push(RecoveredRecordField {
            name: column_names[col_idx].clone(),
            value,
        });
    }
    if cursor != body.len() || !non_trivial {
        return None;
    }
    Some(fields)
}

/// Try to decode a record whose entire payload starts at `data[0]` (cell
/// `payload_size`/`rowid` header bytes were overwritten, payload intact).
fn try_full_payload_fields(
    data: &[u8],
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
) -> Option<Vec<RecoveredRecordField>> {
    let n = column_names.len();
    if n == 0 || data.is_empty() {
        return None;
    }
    let (header_size_u64, header_varint_len) = read_sqlite_varint(data)?;
    let header_size = usize::try_from(header_size_u64).ok()?;
    if header_size < header_varint_len.saturating_add(1) || header_size > data.len() {
        return None;
    }
    let mut pos = header_varint_len;
    let mut serials = Vec::with_capacity(n);
    while pos < header_size {
        let (serial, consumed) = read_sqlite_varint(&data[pos..header_size])?;
        if serial == 10 || serial == 11 {
            return None;
        }
        serials.push(serial);
        pos = pos.checked_add(consumed)?;
        if serials.len() > n {
            return None;
        }
    }
    if pos != header_size || serials.len() != n {
        return None;
    }
    let total_len = serials.iter().try_fold(0usize, |acc, &serial| {
        acc.checked_add(serial_type_len(serial)?)
    })?;
    let body_end = header_size.checked_add(total_len)?;
    if body_end > data.len() || data.len() - body_end > 2 {
        return None;
    }
    decode_suffix_fields(
        &serials,
        &data[header_size..body_end],
        0,
        column_names,
        pk_columns,
    )
}

/// Carve a record from a freeblock payload slice whose first 4 bytes were
/// overwritten by `[next_freeblock: u16, freeblock_len: u16]`.
///
/// Supports:
/// 1. intact cells shifted inside a coalesced freeblock (strict cell parse), and
/// 2. a leading cell whose `payload_size`/`rowid` (and possibly leading record
///    header bytes) were overwritten, by matching the remaining serial-type
///    suffix against the exact remaining body length (0..=4 padding bytes).
fn parse_overwritten_freeblock_record(
    data: &[u8],
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
) -> Option<Vec<RecoveredRecordField>> {
    let n = column_names.len();
    if n == 0 || data.is_empty() {
        return None;
    }
    if let Some(fields) = try_full_payload_fields(data, column_names, pk_columns) {
        return Some(fields);
    }
    let max_skip = data.len().min(4);
    let mut best: Option<((usize, usize, usize), Vec<RecoveredRecordField>)> = None;
    for skip in 0..=max_skip {
        let mut pos = skip;
        let mut serials: Vec<u64> = Vec::new();
        let mut total_len = 0usize;
        for _ in 0..n {
            let Some(tail) = data.get(pos..) else {
                break;
            };
            let Some((serial, used)) = read_sqlite_varint(tail) else {
                break;
            };
            if serial == 10 || serial == 11 {
                break;
            }
            let Some(len) = serial_type_len(serial) else {
                break;
            };
            if len > data.len() {
                break;
            }
            let Some(next_pos) = pos.checked_add(used) else {
                break;
            };
            if next_pos > data.len() {
                break;
            }
            let Some(new_total) = total_len.checked_add(len) else {
                break;
            };
            serials.push(serial);
            total_len = new_total;
            pos = next_pos;
            let Some(body_end) = pos.checked_add(total_len) else {
                break;
            };
            if body_end > data.len() {
                break;
            }
            let leftover = data.len() - body_end;
            if leftover > 2 {
                continue;
            }
            let lost_cols = n - serials.len();
            let Some(fields) = decode_suffix_fields(
                &serials,
                &data[pos..body_end],
                lost_cols,
                column_names,
                pk_columns,
            ) else {
                continue;
            };
            let score = (serials.len(), usize::MAX - skip, usize::MAX - leftover);
            if best
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                best = Some((score, fields));
            }
        }
    }
    if best.is_some() {
        return best.map(|(_, fields)| fields);
    }
    // N-29 / N-35: Single-column overwritten freeblock fallback.
    // SQLite's 4-byte freeblock header consumes `[payload_len, rowid, header_len, serial]`,
    // leaving only the raw column body. Check clean printable UTF-8 TEXT *before* 8-byte REAL
    // so 8-byte ASCII strings like `">abcdefg"` are never misclassified as IEEE-754 floats.
    if n == 1 {
        let col_name = column_names[0].clone();
        if data.len() <= 4096 && is_clean_carved_text(data) {
            if let Ok(text) = std::str::from_utf8(data) {
                if !text.trim().is_empty() {
                    return Some(vec![RecoveredRecordField {
                        name: col_name,
                        value: text.to_string(),
                    }]);
                }
            }
        }
        if data.len() == 8 && non_zero_finite_real(data) {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(data);
            let value = f64::from_be_bytes(raw);
            if value.is_normal() && value.abs() >= 1e-12 && value.abs() <= 1e15 {
                let hex: String = data.iter().map(|b| format!("{b:02X}")).collect();
                // N-38: Without declared column affinity in this carving path, an 8-byte
                // payload may originate from REAL, INTEGER (e.g. 2^62), or BLOB. Place raw hex
                // first and explicitly mark the type ambiguity so reports never assert REAL.
                return Some(vec![RecoveredRecordField {
                    name: col_name,
                    value: format!("0x{hex} (possible REAL {value}; header overwritten)"),
                }]);
            }
        }
    }
    None
}

/// Carve all structured records from a merged freeblock payload slice whose
/// first 4 bytes were overwritten by `[next_freeblock: u16, freeblock_len: u16]`.
///
/// Trailing intact cells are decoded strictly with their real rowids first; the
/// remaining prefix (the trailing bytes of the overwritten first cell) is then
/// decoded with the overwritten-header parser and `rowid = -1`.
///
/// Forensic boundary: for a single-column record whose leading bytes were
/// overwritten by SQLite's 4-byte freeblock header, the record header and
/// serial type are gone. `parse_overwritten_freeblock_record` recovers clean
/// printable UTF-8 TEXT first, and for exact 8-byte normal IEEE-754 payloads
/// outputs raw hex plus an explicit `(possible REAL ...; header overwritten)`
/// ambiguity marker because INTEGER/BLOB payloads share the same byte layout.
fn carve_freeblock_records(
    fb_slice: &[u8],
    fb_start_offset: u64,
    column_names: &[String],
    pk_columns: Option<&HashSet<usize>>,
    usable_page_size: usize,
    cancel: Option<&AtomicBool>,
) -> Vec<CarvedFreeblockRecord> {
    if fb_slice.is_empty() || column_names.is_empty() || is_cancelled(cancel) {
        return Vec::new();
    }
    let (first_intact_start, intact_records) = find_intact_trailing_chain(
        fb_slice,
        fb_start_offset.saturating_add(4),
        column_names,
        pk_columns,
        usable_page_size,
        cancel,
    );
    if is_cancelled(cancel) {
        return Vec::new();
    }
    if !intact_records.is_empty() {
        let mut records = Vec::new();
        let prefix = &fb_slice[..first_intact_start];
        if !prefix.is_empty() {
            if let Some(fields) =
                parse_overwritten_freeblock_record(prefix, column_names, pk_columns)
            {
                records.push(CarvedFreeblockRecord {
                    file_offset: fb_start_offset,
                    rowid: -1,
                    fields,
                });
            }
        }
        records.extend(intact_records);
        return records;
    }
    // Real SQLite coalescing leaves a 4-byte stale freeblock header at the
    // start of every absorbed cell, so no trailing cell stays intact. Partition
    // the block using those embedded header lengths and decode every cell tail.
    carve_overwritten_block(fb_slice, fb_start_offset, column_names, pk_columns, cancel)
}

#[allow(clippy::too_many_arguments)]
fn parse_leaf_table_page_records(
    page_number: u32,
    buf: &[u8],
    file_base_offset: u64,
    wal_frame_index: Option<u32>,
    table_map: Option<&PageTableMap>,
    pk_columns: &HashMap<String, HashSet<usize>>,
    usable_page_size: usize,
) -> Vec<RecoveredRecord> {
    let hdr_off = if page_number == 1 { 100usize } else { 0usize };
    if buf.len() < hdr_off + 8 || buf[hdr_off] != 0x0d {
        return Vec::new();
    }
    let cell_count = u16::from_be_bytes([buf[hdr_off + 3], buf[hdr_off + 4]]) as usize;
    let ptr_base = hdr_off + 8;
    let schema = table_map.and_then(|map| map.get(&page_number));
    // N-06: never emit structured records from pages that are not mapped to a
    // user table (notably `sqlite_master` on page 1). When no map is supplied
    // at all, keep legacy behavior for non-schema pages for compatibility.
    if schema.is_none() && (table_map.is_some() || page_number == 1) {
        return Vec::new();
    }
    let table_name = schema.map(|(name, _)| name.clone());
    let empty_columns: &[String] = &[];
    let column_names: &[String] = schema
        .map(|(_, columns)| columns.as_slice())
        .unwrap_or(empty_columns);
    let table_pk = table_name.as_ref().and_then(|name| pk_columns.get(name));
    let usable = usable_page_size.min(buf.len());
    let mut records = Vec::new();
    for idx in 0..cell_count {
        let ptr_pos = ptr_base + idx * 2;
        if ptr_pos + 2 > buf.len() {
            break;
        }
        let cell_off = u16::from_be_bytes([buf[ptr_pos], buf[ptr_pos + 1]]) as usize;
        if cell_off >= buf.len() {
            continue;
        }
        let Some((payload_size, n1)) = read_sqlite_varint(&buf[cell_off..]) else {
            continue;
        };
        let Some((rowid_u64, n2)) = read_sqlite_varint(&buf[cell_off + n1..]) else {
            continue;
        };
        let payload_start = cell_off.saturating_add(n1).saturating_add(n2);
        if payload_start >= buf.len() {
            continue;
        }
        let total_payload = usize::try_from(payload_size).unwrap_or(usize::MAX);
        let local_len = sqlite_local_payload_len(total_payload, usable)
            .min(buf.len().saturating_sub(payload_start));
        let payload = &buf[payload_start..payload_start + local_len];
        let rowid = rowid_u64 as i64;
        let Some(fields) = decode_record_fields(payload, rowid, column_names, table_pk) else {
            continue;
        };
        records.push(RecoveredRecord {
            page_number,
            wal_frame_index,
            file_offset: file_base_offset + cell_off as u64,
            table_name: table_name.clone(),
            rowid,
            region_kind: "WalOldFrame".to_string(),
            fields,
        });
    }
    records
}

fn record_matches_query(record: &RecoveredRecord, query_lower: &str) -> bool {
    if record
        .table_name
        .as_deref()
        .is_some_and(|name| matches_case_insensitive(name, query_lower))
    {
        return true;
    }
    if record.rowid.to_string().contains(query_lower) {
        return true;
    }
    record.fields.iter().any(|field| {
        matches_case_insensitive(&field.name, query_lower)
            || matches_case_insensitive(&field.value, query_lower)
    })
}

fn names_equal_case_insensitive(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right) || left.to_lowercase() == right.to_lowercase()
}

fn record_matches_target(
    record: &RecoveredRecord,
    target_table: Option<&str>,
    target_rowid: Option<i64>,
) -> bool {
    if let Some(target_table) = target_table {
        let Some(record_table) = record.table_name.as_deref() else {
            return false;
        };
        if !names_equal_case_insensitive(record_table, target_table) {
            return false;
        }
    }
    if let Some(target_rowid) = target_rowid {
        if record.rowid != target_rowid {
            // N-13: freeblock and unallocated-gap records whose leading cell
            // header was overwritten have `rowid == -1`, so still surface them
            // for the exact target table during targeted/tombstone recovery.
            let overwritten_region = record.rowid == -1
                && (record.region_kind.eq_ignore_ascii_case("Freeblock")
                    || record.region_kind.eq_ignore_ascii_case("UnallocatedGap"))
                && target_table.is_some()
                && record.table_name.as_deref().is_some_and(|record_table| {
                    target_table
                        .is_some_and(|target| names_equal_case_insensitive(record_table, target))
                });
            if !overwritten_region {
                return false;
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn accept_recovered_record(
    record: RecoveredRecord,
    query_lower: Option<&str>,
    target_table: Option<&str>,
    target_rowid: Option<i64>,
    records: &mut Vec<RecoveredRecord>,
    seen_records: &mut HashSet<RecordDedupKey>,
    max_results: usize,
    records_truncated: &mut bool,
) {
    if *records_truncated {
        return;
    }
    if !record_matches_target(&record, target_table, target_rowid) {
        return;
    }
    if let Some(query_lower) = query_lower {
        if !record_matches_query(&record, query_lower) {
            return;
        }
    }
    let key = (
        record.table_name.clone(),
        record.rowid,
        record
            .fields
            .iter()
            .map(|field| (field.name.clone(), field.value.clone()))
            .collect::<Vec<_>>(),
    );
    if seen_records.contains(&key) {
        return;
    }
    if records.len() >= max_results {
        *records_truncated = true;
        return;
    }
    seen_records.insert(key);
    records.push(record);
}

pub(crate) fn query_integer_pk_columns_connection(
    connection: &rusqlite::Connection,
) -> HashMap<String, HashSet<usize>> {
    let mut result = HashMap::new();
    let Ok(mut stmt) = connection.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
    else {
        return result;
    };
    let table_names: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default();
    for table_name in table_names {
        let escaped = table_name.replace('"', "\"\"");
        let Ok(mut info_stmt) = connection.prepare(&format!("PRAGMA table_info(\"{escaped}\")"))
        else {
            continue;
        };
        let Ok(rows) = info_stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(5)?,
            ))
        }) else {
            continue;
        };
        let mut pk_entries = Vec::new();
        let mut pk_count = 0usize;
        for (cid, declared_type, pk) in rows.filter_map(Result::ok) {
            if pk > 0 {
                pk_count += 1;
                if let Ok(cid) = usize::try_from(cid) {
                    pk_entries.push((cid, declared_type));
                }
            }
        }
        if pk_count == 1 {
            if let Some((cid, declared_type)) = pk_entries.first() {
                if declared_type.eq_ignore_ascii_case("INTEGER") {
                    result.insert(table_name, HashSet::from([*cid]));
                }
            }
        }
    }
    result
}

/// Open an immutable read-only hardened connection so schema inspection never
/// touches or creates `-shm`/`-wal` files in the original evidence directory.
fn query_integer_pk_columns_immutable(db_path: &Path) -> HashMap<String, HashSet<usize>> {
    let Ok(connection) = crate::hardening::open_hardened(db_path, ViewMode::MainOnly) else {
        return HashMap::new();
    };
    query_integer_pk_columns_connection(&connection)
}

type RecordDedupKey = (Option<String>, i64, Vec<(String, String)>);

struct WalRecordContext<'a> {
    query_lower: Option<&'a str>,
    target_table: Option<&'a str>,
    target_rowid: Option<i64>,
    table_map: Option<&'a PageTableMap>,
    pk_columns: &'a HashMap<String, HashSet<usize>>,
    records: &'a mut Vec<RecoveredRecord>,
    seen_records: &'a mut HashSet<RecordDedupKey>,
    max_results: usize,
    records_truncated: bool,
}

struct WalScanStats {
    frames_total: u32,
    frames_scanned: u32,
    old_frames_scanned: u32,
    wal_truncated: bool,
}

/// Scan only superseded (overwritten) WAL frames in `<db_path>-wal`.
///
/// Validates WAL header checksum, frame salt-1/salt-2, and cumulative frame
/// checksums, and tracks SQLite commit boundaries (`db_size_after_commit > 0`):
/// - Uncommitted/rolled-back trailing frames are never treated as live committed state.
/// - The latest committed frame for each `page_no` is live and is NEVER classified as deleted.
/// - Only frames superseded by a strictly newer committed frame for the same `page_no`
///   are carved as `WalOldFrame`.
#[allow(clippy::too_many_arguments)]
fn scan_superseded_wal_frames(
    db_path: &Path,
    max_frames: usize,
    max_results: usize,
    reserved_bytes: usize,
    results: &mut Vec<RecoveredFragment>,
    truncated_results: &mut bool,
    record_ctx: &mut WalRecordContext<'_>,
    cancel: Option<&AtomicBool>,
) -> Result<WalScanStats, ServiceError> {
    let empty = WalScanStats {
        frames_total: 0,
        frames_scanned: 0,
        old_frames_scanned: 0,
        wal_truncated: false,
    };
    if is_cancelled(cancel) {
        return Err(ServiceError::Cancelled(
            "deleted recovery cancelled".to_string(),
        ));
    }
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = Path::new(&wal_os);
    if !wal_path.is_file() {
        return Ok(empty);
    }
    let Ok(mut file) = File::open(wal_path) else {
        return Ok(empty);
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return Ok(empty);
    };
    if len < 32 {
        return Ok(empty);
    }
    let mut hdr = [0u8; 32];
    if file.read_exact(&mut hdr).is_err() {
        return Ok(empty);
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let big_endian_cksum = match magic {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Ok(empty),
    };
    let page_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Ok(empty);
    }
    let usable_page_size = page_size.saturating_sub(reserved_bytes);
    let hdr_salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let hdr_salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let hdr_s0 = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let hdr_s1 = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
    let (calc_hdr_s0, calc_hdr_s1) = wal_checksum_step(&hdr[..24], big_endian_cksum, 0, 0);
    if calc_hdr_s0 != hdr_s0 || calc_hdr_s1 != hdr_s1 {
        return Ok(empty);
    }

    let frame_stride = 24usize + page_size;
    let total_physical_frames = if len < 32 {
        0
    } else {
        ((len - 32) / frame_stride as u64).min(u64::from(u32::MAX)) as u32
    };
    let wal_truncated = (total_physical_frames as usize) > max_frames;

    // Pass 1: validate frame salt + cumulative checksum and track committed transactions.
    let mut committed_frames: Vec<(usize, u32, u64)> = Vec::new();
    let mut pending_tx: Vec<(usize, u32, u64)> = Vec::new();
    let mut latest_committed_by_page: HashMap<u32, usize> = HashMap::new();
    let mut frame_hdr = [0u8; 24];
    let mut payload = vec![0u8; page_size];
    let mut offset = 32u64;
    let mut idx = 0usize;
    let mut cksum_s0 = hdr_s0;
    let mut cksum_s1 = hdr_s1;
    let mut frames_scanned = 0u32;

    while offset + (frame_stride as u64) <= len && idx < max_frames {
        if is_cancelled(cancel) {
            return Err(ServiceError::Cancelled(
                "deleted recovery cancelled".to_string(),
            ));
        }
        if file.seek(SeekFrom::Start(offset)).is_err()
            || file.read_exact(&mut frame_hdr).is_err()
            || file.read_exact(&mut payload).is_err()
        {
            break;
        }
        let page_no = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let db_size_after_commit =
            u32::from_be_bytes([frame_hdr[4], frame_hdr[5], frame_hdr[6], frame_hdr[7]]);
        let salt1 = u32::from_be_bytes([frame_hdr[8], frame_hdr[9], frame_hdr[10], frame_hdr[11]]);
        let salt2 =
            u32::from_be_bytes([frame_hdr[12], frame_hdr[13], frame_hdr[14], frame_hdr[15]]);
        let frame_s0 =
            u32::from_be_bytes([frame_hdr[16], frame_hdr[17], frame_hdr[18], frame_hdr[19]]);
        let frame_s1 =
            u32::from_be_bytes([frame_hdr[20], frame_hdr[21], frame_hdr[22], frame_hdr[23]]);

        if salt1 != hdr_salt1 || salt2 != hdr_salt2 {
            // Reached frames from an older WAL generation (pre-restart); stop active chain.
            break;
        }
        let (s0_hdr, s1_hdr) =
            wal_checksum_step(&frame_hdr[..8], big_endian_cksum, cksum_s0, cksum_s1);
        let (s0_all, s1_all) = wal_checksum_step(&payload, big_endian_cksum, s0_hdr, s1_hdr);
        if s0_all != frame_s0 || s1_all != frame_s1 {
            // Invalid checksum terminates the valid WAL chain.
            break;
        }
        cksum_s0 = s0_all;
        cksum_s1 = s1_all;
        frames_scanned += 1;

        if page_no > 0 {
            pending_tx.push((idx, page_no, offset));
        }
        if db_size_after_commit > 0 {
            for (f_idx, f_page, f_off) in pending_tx.drain(..) {
                latest_committed_by_page.insert(f_page, f_idx);
                committed_frames.push((f_idx, f_page, f_off));
            }
        }

        offset += frame_stride as u64;
        idx += 1;
    }

    // Pass 2: carve ONLY committed frames whose page_no has a strictly newer committed frame.
    let mut old_scanned = 0u32;
    for (frame_idx, page_no, frame_offset) in &committed_frames {
        if is_cancelled(cancel) {
            return Err(ServiceError::Cancelled(
                "deleted recovery cancelled".to_string(),
            ));
        }
        if *truncated_results && record_ctx.records_truncated {
            // Both budgets have actually dropped qualifying output; stop scanning further WAL frames.
            break;
        }
        if latest_committed_by_page.get(page_no) == Some(frame_idx) {
            continue; // Latest live committed frame for this page — NEVER classify as deleted.
        }
        if file.seek(SeekFrom::Start(*frame_offset + 24)).is_err()
            || file.read_exact(&mut payload).is_err()
        {
            break;
        }
        old_scanned += 1;
        let frame_number = u32::try_from(*frame_idx + 1).ok();
        let table_name_owned = record_ctx
            .table_map
            .and_then(|map| map.get(page_no).map(|(name, _)| name.clone()));
        if !*truncated_results {
            carve_printable_runs(
                &payload,
                *frame_offset + 24,
                *page_no,
                DeletedStatus::WalOldFrame,
                "WalOldFrame",
                results,
                max_results,
                truncated_results,
                table_name_owned.as_deref(),
                frame_number,
                record_ctx.query_lower,
            );
        }
        let target_matches_page = record_ctx.target_table.is_none_or(|target| {
            table_name_owned
                .as_deref()
                .is_some_and(|name| names_equal_case_insensitive(name, target))
        });
        if !record_ctx.records_truncated && target_matches_page {
            let parsed = parse_leaf_table_page_records(
                *page_no,
                &payload,
                *frame_offset + 24,
                frame_number,
                record_ctx.table_map,
                record_ctx.pk_columns,
                usable_page_size,
            );
            for record in parsed {
                accept_recovered_record(
                    record,
                    record_ctx.query_lower,
                    record_ctx.target_table,
                    record_ctx.target_rowid,
                    record_ctx.records,
                    record_ctx.seen_records,
                    record_ctx.max_results,
                    &mut record_ctx.records_truncated,
                );
                if record_ctx.records_truncated {
                    break;
                }
            }
        }
    }

    Ok(WalScanStats {
        frames_total: total_physical_frames,
        frames_scanned,
        old_frames_scanned: old_scanned,
        wal_truncated,
    })
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// Scan up to `max_pages` pages of a SQLite database (plus superseded `-wal` frames)
/// and return a structured [`RecoveryReport`] with coverage and truncation metadata.
pub fn recover_deleted_report(
    path: &Path,
    max_pages: u32,
    max_results: usize,
) -> Result<RecoveryReport, String> {
    recover_deleted_report_filtered(path, max_pages, max_results, None, None)
        .map_err(|error| error.to_string())
}

/// Server-side filtered recovery scan. When `query` is non-empty (case-insensitive
/// substring match), only matching fragments and structured records are retained
/// and counted against `max_results`.
pub fn recover_deleted_report_filtered(
    path: &Path,
    max_pages: u32,
    max_results: usize,
    query: Option<&str>,
    table_map: Option<&PageTableMap>,
) -> Result<RecoveryReport, ServiceError> {
    recover_deleted_report_filtered_with_pk_columns(
        path,
        max_pages,
        max_results,
        query,
        table_map,
        None,
        None,
    )
}

/// Filtered recovery scan that reuses integer primary-key metadata already
/// extracted from an opened hardened [`crate::SqliteSource`] connection, so no
/// additional SQLite connection is opened against the evidence directory.
#[allow(clippy::too_many_arguments)]
pub fn recover_deleted_report_filtered_with_pk_columns(
    path: &Path,
    max_pages: u32,
    max_results: usize,
    query: Option<&str>,
    table_map: Option<&PageTableMap>,
    supplied_pk_columns: Option<&HashMap<String, HashSet<usize>>>,
    cancel: Option<&AtomicBool>,
) -> Result<RecoveryReport, ServiceError> {
    recover_deleted_report_targeted(
        path,
        max_pages,
        max_results,
        query,
        None,
        None,
        table_map,
        supplied_pk_columns,
        cancel,
    )
}

/// Targeted recovery scan for a specific table (case-insensitive) and/or
/// rowid. Target filtering is applied before the `max_results` budget, so
/// unrelated records cannot truncate out the requested tombstone.
#[allow(clippy::too_many_arguments)]
pub fn recover_deleted_report_targeted(
    path: &Path,
    max_pages: u32,
    max_results: usize,
    query: Option<&str>,
    target_table: Option<&str>,
    target_rowid: Option<i64>,
    table_map: Option<&PageTableMap>,
    supplied_pk_columns: Option<&HashMap<String, HashSet<usize>>>,
    cancel: Option<&AtomicBool>,
) -> Result<RecoveryReport, ServiceError> {
    if is_cancelled(cancel) {
        return Err(ServiceError::Cancelled(
            "deleted recovery cancelled".to_string(),
        ));
    }
    let query_lower = normalize_query(query);
    let reader = SqlitePageReader::open(path).map_err(ServiceError::Io)?;
    let header = reader.header().clone();
    let reserved_bytes = usize::from(header.reserved_bytes);
    let usable_page_size = usize::try_from(header.page_size)
        .unwrap_or(0)
        .saturating_sub(reserved_bytes);
    let page_budget = max_pages.max(1);
    let total_pages = header.page_count;
    let scan_limit = (total_pages.min(u64::from(page_budget))) as u32;
    let truncated_pages = total_pages > u64::from(page_budget);
    let (freelist_trunks, freelist_leaves) =
        collect_freelist_pages(&reader, header.freelist_trunk_page, page_budget);
    let fallback_pk_columns;
    let pk_columns = match supplied_pk_columns {
        Some(pk_columns) => pk_columns,
        None => {
            fallback_pk_columns = query_integer_pk_columns_immutable(path);
            &fallback_pk_columns
        }
    };
    let mut results = Vec::new();
    let mut records = Vec::new();
    let mut seen_records = HashSet::new();
    let mut truncated_results = false;
    let mut records_truncated = false;
    let mut pages_scanned = 0u32;
    let mut freelist_trunks_scanned = 0u32;
    let mut freelist_leaves_scanned = 0u32;
    let query_ref = query_lower.as_deref();

    for page_no in 1..=scan_limit {
        if is_cancelled(cancel) {
            return Err(ServiceError::Cancelled(
                "deleted recovery cancelled".to_string(),
            ));
        }
        let Ok(page) = reader.read_page(page_no) else {
            continue;
        };
        pages_scanned += 1;
        let raw = &page.raw_bytes;
        let page_base = page.summary.offset;
        let hdr_off = if page_no == 1 { 100usize } else { 0usize };
        if raw.len() < hdr_off + 8 {
            continue;
        }
        let page_schema = table_map.and_then(|map| map.get(&page_no));
        let table_name_owned = page_schema.map(|(name, _)| name.clone());
        let table_name = table_name_owned.as_deref();

        // 1. Freelist trunk / leaf pages
        if freelist_trunks.contains(&page_no) {
            freelist_trunks_scanned += 1;
            carve_printable_runs(
                raw,
                page_base,
                page_no,
                DeletedStatus::Deleted,
                "FreelistTrunk",
                &mut results,
                max_results,
                &mut truncated_results,
                table_name,
                None,
                query_ref,
            );
            continue;
        }
        if freelist_leaves.contains(&page_no) {
            freelist_leaves_scanned += 1;
            carve_printable_runs(
                raw,
                page_base,
                page_no,
                DeletedStatus::Deleted,
                "FreelistLeaf",
                &mut results,
                max_results,
                &mut truncated_results,
                table_name,
                None,
                query_ref,
            );
            continue;
        }

        // 2. Leaf Table B-Tree (0x0d): unallocated gap + freeblock chain
        let page_type = raw[hdr_off];
        if page_type == 0x0d {
            let first_freeblock = u16::from_be_bytes([raw[hdr_off + 1], raw[hdr_off + 2]]) as usize;
            let cell_count = u16::from_be_bytes([raw[hdr_off + 3], raw[hdr_off + 4]]) as usize;
            let cell_content_start = {
                let v = u16::from_be_bytes([raw[hdr_off + 5], raw[hdr_off + 6]]) as usize;
                if v == 0 {
                    raw.len()
                } else {
                    v.min(raw.len())
                }
            };
            let gap_start = (hdr_off + 8 + cell_count * 2).min(raw.len());
            if gap_start < cell_content_start {
                carve_printable_runs(
                    &raw[gap_start..cell_content_start],
                    page_base + gap_start as u64,
                    page_no,
                    DeletedStatus::Unallocated,
                    "UnallocatedGap",
                    &mut results,
                    max_results,
                    &mut truncated_results,
                    table_name,
                    None,
                    query_ref,
                );
                // N-13: structured intact-cell carving for mapped user table
                // unallocated gap regions.
                if let Some((schema_name, columns)) = page_schema {
                    let target_matches_page = target_table
                        .is_none_or(|target| names_equal_case_insensitive(schema_name, target));
                    if target_matches_page && !columns.is_empty() && !records_truncated {
                        let table_pk = pk_columns.get(schema_name);
                        let carved = carve_intact_region_cells(
                            &raw[gap_start..cell_content_start],
                            page_base + gap_start as u64,
                            columns.as_slice(),
                            table_pk,
                            usable_page_size,
                            cancel,
                        );
                        for carved_record in carved {
                            let record = RecoveredRecord {
                                page_number: page_no,
                                wal_frame_index: None,
                                file_offset: carved_record.file_offset,
                                table_name: Some(schema_name.clone()),
                                rowid: carved_record.rowid,
                                region_kind: "UnallocatedGap".to_string(),
                                fields: carved_record.fields,
                            };
                            accept_recovered_record(
                                record,
                                query_ref,
                                target_table,
                                target_rowid,
                                &mut records,
                                &mut seen_records,
                                max_results,
                                &mut records_truncated,
                            );
                            if records_truncated {
                                break;
                            }
                        }
                    }
                }
            }

            // Walk freeblock linked list safely (guard against cycles)
            let mut fb = first_freeblock;
            let mut hops = 0usize;
            while fb >= hdr_off + 8 && fb + 4 <= raw.len() && hops < 1024 {
                let next_fb = u16::from_be_bytes([raw[fb], raw[fb + 1]]) as usize;
                let fb_len = u16::from_be_bytes([raw[fb + 2], raw[fb + 3]]) as usize;
                let fb_end = fb.saturating_add(fb_len).min(raw.len());
                if fb_end > fb + 4 {
                    let freeblock_slice = &raw[fb + 4..fb_end];
                    carve_printable_runs(
                        freeblock_slice,
                        page_base + (fb + 4) as u64,
                        page_no,
                        DeletedStatus::Deleted,
                        "Freeblock",
                        &mut results,
                        max_results,
                        &mut truncated_results,
                        table_name,
                        None,
                        query_ref,
                    );
                    // N-03: structured record carving for mapped user table
                    // freeblocks (freelist pages stay text-only).
                    if let Some((schema_name, columns)) = page_schema {
                        let target_matches_page = target_table
                            .is_none_or(|target| names_equal_case_insensitive(schema_name, target));
                        if target_matches_page && !columns.is_empty() && !records_truncated {
                            let table_pk = pk_columns.get(schema_name);
                            let carved = carve_freeblock_records(
                                freeblock_slice,
                                page_base + fb as u64,
                                columns.as_slice(),
                                table_pk,
                                usable_page_size,
                                cancel,
                            );
                            for carved_record in carved {
                                let record = RecoveredRecord {
                                    page_number: page_no,
                                    wal_frame_index: None,
                                    file_offset: carved_record.file_offset,
                                    table_name: Some(schema_name.clone()),
                                    rowid: carved_record.rowid,
                                    region_kind: "Freeblock".to_string(),
                                    fields: carved_record.fields,
                                };
                                accept_recovered_record(
                                    record,
                                    query_ref,
                                    target_table,
                                    target_rowid,
                                    &mut records,
                                    &mut seen_records,
                                    max_results,
                                    &mut records_truncated,
                                );
                                if records_truncated {
                                    break;
                                }
                            }
                        }
                    }
                }
                if next_fb == 0 || next_fb <= fb {
                    break;
                }
                fb = next_fb;
                hops += 1;
            }
        }
    }

    // 3. Superseded companion `-wal` frames only (never live latest WAL frames)
    let mut record_ctx = WalRecordContext {
        query_lower: query_ref,
        target_table,
        target_rowid,
        table_map,
        pk_columns,
        records: &mut records,
        seen_records: &mut seen_records,
        max_results,
        records_truncated,
    };
    let wal_stats = scan_superseded_wal_frames(
        path,
        page_budget as usize,
        max_results,
        reserved_bytes,
        &mut results,
        &mut truncated_results,
        &mut record_ctx,
        cancel,
    )?;
    let records_truncated = record_ctx.records_truncated;
    let truncated_results = truncated_results || records_truncated;

    Ok(RecoveryReport {
        pages_scanned,
        total_pages,
        freelist_trunks_scanned,
        freelist_leaves_scanned,
        wal_frames_total: wal_stats.frames_total,
        wal_frames_scanned: wal_stats.frames_scanned,
        wal_old_frames_scanned: wal_stats.old_frames_scanned,
        wal_truncated: wal_stats.wal_truncated,
        truncated_pages,
        truncated_results,
        records_truncated,
        fragments: results,
        records,
    })
}

/// Backward-compatible wrapper returning only the carved fragments list.
pub fn recover_deleted_fragments(
    path: &Path,
    max_pages: u32,
    max_results: usize,
) -> Result<Vec<RecoveredFragment>, String> {
    recover_deleted_report(path, max_pages, max_results).map(|report| report.fragments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::{tempdir, NamedTempFile};

    #[test]
    fn recovers_deleted_row_text_from_sqlite_freeblock_or_unallocated() {
        let tmp = NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch(
                "PRAGMA secure_delete = OFF;
                 CREATE TABLE secrets (id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO secrets (body) VALUES ('KEEP_THIS_ROW_VISIBLE');
                 INSERT INTO secrets (body) VALUES ('DELETED_FORENSIC_MARKER_987654');
                 INSERT INTO secrets (body) VALUES ('已删除中文取证标记测试');
                 DELETE FROM secrets WHERE id IN (2, 3);",
            )
            .unwrap();
        }
        let report = recover_deleted_report(tmp.path(), 64, 100).unwrap();
        assert!(report.pages_scanned >= 1);
        assert!(
            report
                .fragments
                .iter()
                .any(|f| f.text_preview.contains("DELETED_FORENSIC_MARKER_987654")),
            "expected ASCII deleted marker, got: {:?}",
            report.fragments
        );
        assert!(
            report
                .fragments
                .iter()
                .any(|f| f.text_preview.contains("已删除中文取证标记测试")),
            "expected UTF-8 CJK deleted marker, got: {:?}",
            report.fragments
        );
    }

    #[test]
    fn live_wal_rows_are_not_misclassified_and_superseded_wal_frames_are_recovered() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wal_rec.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO logs (id, msg) VALUES (1, 'LIVE_ONLY_WAL_ROW_1111');",
        )
        .unwrap();

        // While only a single live WAL frame exists for page 2, it must NOT be reported as deleted.
        let report_live = recover_deleted_report(&db_path, 64, 100).unwrap();
        assert!(
            !report_live
                .fragments
                .iter()
                .any(|f| f.text_preview.contains("LIVE_ONLY_WAL_ROW_1111")),
            "live WAL row must not be reported as deleted/WalOldFrame: {:?}",
            report_live.fragments
        );

        // Now overwrite that row in a second WAL transaction so the first WAL frame is superseded.
        conn.execute(
            "UPDATE logs SET msg = 'UPDATED_LIVE_ROW_2222' WHERE id = 1",
            [],
        )
        .unwrap();

        let report_overwritten = recover_deleted_report(&db_path, 64, 100).unwrap();
        assert!(report_overwritten.wal_old_frames_scanned >= 1);
        assert!(
            report_overwritten.fragments.iter().any(|f| {
                f.status == DeletedStatus::WalOldFrame
                    && f.text_preview.contains("LIVE_ONLY_WAL_ROW_1111")
            }),
            "superseded WAL frame should be recovered as WalOldFrame: {:?}",
            report_overwritten.fragments
        );
        drop(conn);
    }

    #[test]
    fn v2_04_uncommitted_trailing_wal_frame_does_not_supersede_committed_live_frame() {
        use std::io::Write as _;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wal_uncommitted.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA page_size = 4096;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO t VALUES (1, 'base');",
            )
            .unwrap();
        }
        // Build a synthetic valid WAL with:
        // - Frame 0: page 2, COMMITTED (db_size_after_commit = 2), contains "COMMITTED_LIVE_TOKEN"
        // - Frame 1: page 2, UNCOMMITTED (db_size_after_commit = 0), contains "UNCOMMITTED_DRAFT"
        let page_size = 4096usize;
        let salt1 = 0x1122_3344u32;
        let salt2 = 0x5566_7788u32;
        let mut wal = Vec::new();
        let mut hdr = [0u8; 32];
        hdr[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes()); // little-endian checksums
        hdr[4..8].copy_from_slice(&3007000u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
        hdr[16..20].copy_from_slice(&salt1.to_be_bytes());
        hdr[20..24].copy_from_slice(&salt2.to_be_bytes());
        let (mut s0, mut s1) = wal_checksum_step(&hdr[..24], false, 0, 0);
        hdr[24..28].copy_from_slice(&s0.to_be_bytes());
        hdr[28..32].copy_from_slice(&s1.to_be_bytes());
        wal.extend_from_slice(&hdr);

        let mut push_frame = |page_no: u32, commit_db_size: u32, marker: &[u8]| {
            let mut fhdr = [0u8; 24];
            fhdr[0..4].copy_from_slice(&page_no.to_be_bytes());
            fhdr[4..8].copy_from_slice(&commit_db_size.to_be_bytes());
            fhdr[8..12].copy_from_slice(&salt1.to_be_bytes());
            fhdr[12..16].copy_from_slice(&salt2.to_be_bytes());
            let mut payload = vec![0u8; page_size];
            payload[16..16 + marker.len()].copy_from_slice(marker);
            let (ns0, ns1) = wal_checksum_step(&fhdr[..8], false, s0, s1);
            let (ns0, ns1) = wal_checksum_step(&payload, false, ns0, ns1);
            s0 = ns0;
            s1 = ns1;
            fhdr[16..20].copy_from_slice(&s0.to_be_bytes());
            fhdr[20..24].copy_from_slice(&s1.to_be_bytes());
            wal.extend_from_slice(&fhdr);
            wal.extend_from_slice(&payload);
        };

        push_frame(2, 2, b"COMMITTED_LIVE_TOKEN");
        push_frame(2, 0, b"UNCOMMITTED_DRAFT_TOKEN");

        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let mut f = File::create(&wal_os).unwrap();
        f.write_all(&wal).unwrap();

        let report = recover_deleted_report(&db_path, 64, 100).unwrap();
        assert_eq!(report.wal_frames_total, 2);
        assert_eq!(report.wal_frames_scanned, 2);
        assert!(!report.wal_truncated);
        assert_eq!(
            report.wal_old_frames_scanned, 0,
            "committed live frame must not be superseded by an uncommitted trailing frame"
        );
        assert!(
            !report
                .fragments
                .iter()
                .any(|frag| frag.text_preview.contains("COMMITTED_LIVE_TOKEN")),
            "committed live frame must not be carved as WalOldFrame"
        );
    }

    #[test]
    fn v2_04_wal_truncated_flag_and_exact_max_results_semantics() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wal_budget.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             PRAGMA secure_delete = OFF;
             CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        for i in 0..6 {
            conn.execute(
                "INSERT OR REPLACE INTO items (id, body) VALUES (1, ?1)",
                [format!("WAL_ITERATION_MARKER_{i:02}")],
            )
            .unwrap();
        }

        // Budget of 2 frames on a WAL with >= 6 frames must set wal_truncated=true and report true total.
        let truncated_wal_report = recover_deleted_report(&db_path, 2, 100).unwrap();
        assert!(truncated_wal_report.wal_frames_total >= 6);
        assert_eq!(truncated_wal_report.wal_frames_scanned, 2);
        assert!(truncated_wal_report.wal_truncated);

        // Exact max_results semantics: find total fragments first, then query with exact count vs count-1.
        let full = recover_deleted_report(&db_path, 64, 500).unwrap();
        let exact_n = full.fragments.len();
        assert!(
            exact_n >= 2,
            "expected at least 2 recovered fragments, got {exact_n}"
        );

        let at_exact = recover_deleted_report(&db_path, 64, exact_n).unwrap();
        assert_eq!(at_exact.fragments.len(), exact_n);
        assert!(
            at_exact.truncated_results == at_exact.records_truncated,
            "truncated_results must equal records_truncated when no extra fragments exist"
        );

        let below_exact = recover_deleted_report(&db_path, 64, exact_n - 1).unwrap();
        assert_eq!(below_exact.fragments.len(), exact_n - 1);
        assert!(
            below_exact.truncated_results,
            "having more fragments beyond max_results must set truncated_results=true"
        );
        drop(conn);
    }

    #[test]
    fn g01_wal_old_frame_records_query_filter_is_not_truncated_by_noise() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wal_records.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE assets (id INTEGER PRIMARY KEY, filename TEXT, size INTEGER);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        // Produce several superseded frames: unrelated noise first, then the target row.
        conn.execute(
            "INSERT OR REPLACE INTO assets (id, filename, size) VALUES (1, 'NOISE_FRAME_AAAA', 111)",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE assets SET filename = 'NOISE_FRAME_BBBB', size = 222 WHERE id = 1",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE assets SET filename = 'TARGET_IMG_0001', size = 318970 WHERE id = 1",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE assets SET filename = 'LIVE_FRAME_ZZZZ', size = 999 WHERE id = 1",
            [],
        )
        .unwrap();

        let table_map = {
            let source = crate::SqliteSource::open(
                futileviewer_service::SourceId::new("test-src"),
                db_path.clone(),
                futileviewer_service::ViewMode::MainWithWal,
            )
            .unwrap();
            crate::build_page_table_map(&db_path, &source, None)
        };
        assert!(!table_map.is_empty(), "page table map should be built");

        // Query with max_results = 1 must skip all noise fragments/records and still find the target.
        let report =
            recover_deleted_report_filtered(&db_path, 64, 1, Some("img_0001"), Some(&table_map))
                .unwrap();
        assert!(
            report
                .fragments
                .iter()
                .any(|frag| frag.text_preview.contains("TARGET_IMG_0001")),
            "expected target fragment after server-side filtering: {:?}",
            report.fragments
        );
        let record = report
            .records
            .iter()
            .find(|rec| rec.filename_value().as_deref() == Some("TARGET_IMG_0001"))
            .unwrap_or_else(|| {
                panic!(
                    "expected structured target record, got {:?}",
                    report.records
                )
            });
        assert_eq!(record.rowid, 1);
        assert_eq!(record.table_name.as_deref(), Some("assets"));
        assert_eq!(record.wal_frame_index.map(|v| v > 0), Some(true));
        assert_eq!(record.page_number, 2);
        assert_eq!(record.region_kind, "WalOldFrame");
        let fields: HashMap<&str, &str> = record
            .fields
            .iter()
            .map(|field| (field.name.as_str(), field.value.as_str()))
            .collect();
        assert_eq!(fields.get("id").copied(), Some("1"));
        assert_eq!(fields.get("filename").copied(), Some("TARGET_IMG_0001"));
        assert_eq!(fields.get("size").copied(), Some("318970"));
        assert!(
            report.records.len() <= 1,
            "structured records must respect max_results"
        );

        // Query by numeric value without any text match should still find the record.
        let numeric =
            recover_deleted_report_filtered(&db_path, 64, 10, Some("318970"), Some(&table_map))
                .unwrap();
        assert!(numeric
            .records
            .iter()
            .any(|rec| rec.fields.iter().any(|f| f.value == "318970")));
        drop(conn);
    }

    impl RecoveredRecord {
        fn filename_value(&self) -> Option<String> {
            self.fields
                .iter()
                .find(|field| field.name == "filename")
                .map(|field| field.value.clone())
        }
    }

    #[test]
    fn a22_structured_record_truncation_sets_flags() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wal_record_budget.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             PRAGMA secure_delete = OFF;
             CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        for i in 0..6 {
            conn.execute(
                "INSERT OR REPLACE INTO items (id, body) VALUES (1, ?1)",
                [format!("A22_RECORD_MARKER_{i:02}")],
            )
            .unwrap();
        }
        let report = recover_deleted_report(&db_path, 64, 1).unwrap();
        assert!(report.fragments.len() <= 1);
        assert!(report.records.len() <= 1);
        assert!(
            report.records_truncated,
            "structured records hitting max_results must set records_truncated"
        );
        assert!(
            report.truncated_results,
            "truncated_results must be true when records are truncated"
        );
        drop(conn);
    }

    #[test]
    fn build_page_table_map_uses_wal_overlay_for_wal_only_table_records() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("walonly_table.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             PRAGMA secure_delete = OFF;
             CREATE TABLE base (id INTEGER PRIMARY KEY, body TEXT);
             INSERT INTO base (id, body) VALUES (1, 'BASE_SEED');
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        // Create and mutate a table entirely in the WAL so its root page does not
        // exist in the main database file yet.
        conn.execute_batch(
            "CREATE TABLE walonly (id INTEGER PRIMARY KEY, secret TEXT);
             INSERT INTO walonly (id, secret) VALUES (1, 'WALONLY_OLD_SECRET_1111');
             UPDATE walonly SET secret = 'WALONLY_LIVE_SECRET_2222' WHERE id = 1;",
        )
        .unwrap();

        let table_map = {
            let source = crate::SqliteSource::open(
                futileviewer_service::SourceId::new("walonly-src"),
                db_path.clone(),
                futileviewer_service::ViewMode::MainWithWal,
            )
            .unwrap();
            crate::build_page_table_map(&db_path, &source, None)
        };
        assert!(
            table_map.values().any(|(name, _)| name == "walonly"),
            "WAL-only table root page must be discovered via WAL overlay"
        );

        let report = recover_deleted_report_filtered(
            &db_path,
            64,
            10,
            Some("WALONLY_OLD_SECRET_1111"),
            Some(&table_map),
        )
        .unwrap();
        let record = report
            .records
            .iter()
            .find(|rec| {
                rec.fields
                    .iter()
                    .any(|field| field.value.contains("WALONLY_OLD_SECRET_1111"))
            })
            .unwrap_or_else(|| {
                panic!(
                    "expected structured WAL-only record, got {:?}",
                    report.records
                )
            });
        assert_eq!(record.table_name.as_deref(), Some("walonly"));
        let field_names: Vec<&str> = record
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect();
        assert!(
            field_names.contains(&"id") && field_names.contains(&"secret"),
            "expected real column names, got {field_names:?}"
        );
        assert!(!field_names.iter().any(|name| name.starts_with("col_")));
        drop(conn);
    }

    #[test]
    fn a04_fragment_preview_centers_on_match_past_first_160_chars() {
        let mut text = "A".repeat(200);
        text.push_str("NEEDLE_TOKEN");
        text.push_str(&"B".repeat(200));
        let preview = build_fragment_preview(&text, Some("needle_token"));
        assert!(
            preview.starts_with("..."),
            "preview should have prefix: {preview}"
        );
        assert!(
            preview.ends_with("..."),
            "preview should have suffix: {preview}"
        );
        assert!(
            preview.contains("NEEDLE_TOKEN"),
            "preview must include the matched keyword: {preview}"
        );
        assert_eq!(preview.chars().filter(|c| !matches!(c, '.')).count(), 160);
    }

    #[test]
    fn a04_decode_serial_value_keeps_text_beyond_240_chars_for_matching() {
        let mut text = "x".repeat(500);
        text.push_str("TAIL_KEYWORD_777");
        let serial = 13 + 2 * text.len() as u64;
        let decoded = decode_serial_value(serial, text.as_bytes());
        assert!(decoded.contains("TAIL_KEYWORD_777"));
        assert!(decoded.chars().count() >= 500);
    }

    #[test]
    fn a23_reserved_bytes_reduces_usable_page_size_for_local_payload() {
        let page_size = 4096usize;
        let total_payload = 4050usize;
        let without_reserved = sqlite_local_payload_len(total_payload, page_size);
        let reserved = 64usize;
        let usable = page_size.saturating_sub(reserved);
        let with_reserved = sqlite_local_payload_len(total_payload, usable);
        assert_eq!(without_reserved, total_payload);
        assert!(
            with_reserved < total_payload,
            "reserved bytes must force overflow calculation"
        );
        assert_eq!(with_reserved, sqlite_local_payload_len(total_payload, 4032));
    }

    #[test]
    fn n13_freeblock_keeps_true_rowid_for_genuinely_intact_trailing_cell() {
        // First cell: only the serialized TEXT value tail remains after the
        // 4-byte freeblock header overwrote payload_size/rowid/header bytes.
        let first_body = b"FIRST_ROW";
        let mut fb_slice = vec![(13 + 2 * first_body.len()) as u8];
        fb_slice.extend_from_slice(first_body);
        // Second cell: fully intact with real rowid 2.
        let second_body = b"SECOND_ROW";
        let payload_size = (3 + second_body.len()) as u8;
        let mut cell = vec![payload_size, 2, 3, 0, (13 + 2 * second_body.len()) as u8];
        cell.extend_from_slice(second_body);
        fb_slice.extend_from_slice(&cell);

        let columns = vec!["id".to_string(), "body".to_string()];
        let pk_columns = HashSet::from([0usize]);
        let records =
            carve_freeblock_records(&fb_slice, 4096, &columns, Some(&pk_columns), 4096, None);
        assert_eq!(records.len(), 2, "expected both cells carved: {records:?}");
        let overwritten = records
            .iter()
            .find(|record| record.rowid == -1)
            .expect("overwritten-head record");
        assert!(overwritten
            .fields
            .iter()
            .any(|field| field.name == "body" && field.value == "FIRST_ROW"));
        let intact = records
            .iter()
            .find(|record| record.rowid == 2)
            .expect("intact trailing record keeps true rowid");
        assert!(intact
            .fields
            .iter()
            .any(|field| field.name == "id" && field.value == "2"));
        assert!(intact
            .fields
            .iter()
            .any(|field| field.name == "body" && field.value == "SECOND_ROW"));
    }

    #[test]
    fn n21_targeted_filter_surfaces_unallocated_gap_overwritten_rowid_record() {
        let record = RecoveredRecord {
            page_number: 2,
            wal_frame_index: None,
            file_offset: 4096,
            table_name: Some("Target_Table".to_string()),
            rowid: -1,
            region_kind: "UnallocatedGap".to_string(),
            fields: vec![RecoveredRecordField {
                name: "body".to_string(),
                value: "RECOVERED_GAP_MARKER".to_string(),
            }],
        };
        assert!(
            record_matches_target(&record, Some("target_table"), Some(7)),
            "overwritten UnallocatedGap record must match exact target table"
        );
        assert!(
            !record_matches_target(&record, Some("other_table"), Some(7)),
            "overwritten UnallocatedGap record must not match unrelated table"
        );
        assert!(
            !record_matches_target(&record, None, Some(7)),
            "overwritten rowid=-1 records still require an exact target_table"
        );

        let mut accepted = Vec::new();
        let mut seen = HashSet::new();
        let mut truncated = false;
        accept_recovered_record(
            record.clone(),
            None,
            Some("TARGET_TABLE"),
            Some(7),
            &mut accepted,
            &mut seen,
            10,
            &mut truncated,
        );
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].rowid, -1);
        assert_eq!(accepted[0].region_kind, "UnallocatedGap");
        assert!(!truncated);

        let freeblock = RecoveredRecord {
            region_kind: "freeblock".to_string(),
            ..record
        };
        assert!(record_matches_target(
            &freeblock,
            Some("target_table"),
            Some(7)
        ));
        let wal_old = RecoveredRecord {
            region_kind: "WalOldFrame".to_string(),
            ..freeblock
        };
        assert!(
            !record_matches_target(&wal_old, Some("target_table"), Some(7)),
            "only freeblock/unallocated-gap regions may surface rowid=-1 records"
        );
    }

    #[test]
    fn n21_precancelled_carving_aborts_immediately_cleanly() {
        let cancel = AtomicBool::new(true);
        let columns = vec!["id".to_string(), "body".to_string()];
        let pk_columns = HashSet::from([0usize]);
        let data = vec![0u8; 65_536];

        assert!(
            carve_intact_region_cells(
                &data,
                0,
                &columns,
                Some(&pk_columns),
                65_536,
                Some(&cancel),
            )
            .is_empty(),
            "pre-cancelled unallocated-gap carving must return no records"
        );
        assert!(
            carve_freeblock_records(
                &data[4..],
                4096,
                &columns,
                Some(&pk_columns),
                65_536,
                Some(&cancel),
            )
            .is_empty(),
            "pre-cancelled freeblock carving must return no records"
        );
        let (start, records) = find_intact_trailing_chain(
            &data,
            0,
            &columns,
            Some(&pk_columns),
            65_536,
            Some(&cancel),
        );
        assert_eq!(start, data.len());
        assert!(records.is_empty());
    }

    #[test]
    fn n29_single_column_overwritten_freeblock_recovers_text_and_real_with_raw_hex() {
        let text_cols = vec!["val".to_string()];
        let text_body = b"SINGLE_COL_DELETED_TEXT";
        let text_recs = carve_freeblock_records(text_body, 4096, &text_cols, None, 4096, None);
        assert_eq!(text_recs.len(), 1);
        assert_eq!(text_recs[0].rowid, -1);
        assert_eq!(text_recs[0].fields[0].name, "val");
        assert_eq!(text_recs[0].fields[0].value, "SINGLE_COL_DELETED_TEXT");

        let real_cols = vec!["v".to_string()];
        let sample = 123.456f64;
        let real_body = sample.to_be_bytes();
        let real_recs = carve_freeblock_records(&real_body, 8192, &real_cols, None, 4096, None);
        assert_eq!(real_recs.len(), 1);
        assert_eq!(real_recs[0].rowid, -1);
        assert!(real_recs[0].fields[0].value.starts_with("0x"));
        assert!(real_recs[0].fields[0]
            .value
            .contains("possible REAL 123.456"));
        assert!(real_recs[0].fields[0].value.contains("header overwritten"));

        // N-38: 8-byte INTEGER (2^62 = 0x4000000000000000) / BLOB must preserve raw hex first
        // with an explicit ambiguity marker rather than asserting float `2`.
        let int_cols = vec!["n".to_string()];
        let two_pow_62 = 0x4000_0000_0000_0000u64.to_be_bytes();
        let int_recs = carve_freeblock_records(&two_pow_62, 16_384, &int_cols, None, 4096, None);
        assert_eq!(int_recs.len(), 1);
        assert_eq!(
            int_recs[0].fields[0].value,
            "0x4000000000000000 (possible REAL 2; header overwritten)"
        );

        // N-35: 8-byte printable ASCII text whose high bytes form a normal float exponent
        // must be recovered as TEXT, never misclassified as REAL.
        let eight_byte_text = b">abcdefg";
        let eight_byte_recs =
            carve_freeblock_records(eight_byte_text, 12_288, &text_cols, None, 4096, None);
        assert_eq!(eight_byte_recs.len(), 1);
        assert_eq!(eight_byte_recs[0].fields[0].value, ">abcdefg");

        // Non-UTF-8 arbitrary non-8B binary noise must not fabricate a record.
        let noise = [0xffu8, 0xfe, 0x00, 0x80, 0x99];
        assert!(carve_freeblock_records(&noise, 4096, &text_cols, None, 4096, None).is_empty());
    }
}
