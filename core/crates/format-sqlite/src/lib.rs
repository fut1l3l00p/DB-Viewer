//! Read-only, hardened SQLite reader for ForensicDB Viewer (M1).
//!
//! Provides SQLite header sniffing, hardened connection opening for the
//! working-copy view modes, and a [`SqliteSource`] adapter that exposes
//! datasets, schemas, keyset-paginated rows, row counts and BLOB slices.

mod adapter;
mod hardening;
pub mod page;
pub mod recovery;

pub use adapter::SqliteSource;
pub use hardening::{build_immutable_uri, is_sqlite_header, open_hardened};
pub use page::{SqliteHeaderInfo, SqlitePageReader, WalFrameSummary};
pub use recovery::{
    recover_deleted_fragments, recover_deleted_report, recover_deleted_report_filtered,
    recover_deleted_report_filtered_with_pk_columns, recover_deleted_report_targeted,
    RecoveredFragment, RecoveredRecord, RecoveredRecordField, RecoveryReport,
};

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use forensic_db_model::PageAccess;
use forensic_db_service::CellValue;

use crate::page::read_sqlite_varint;

/// Page number to `(table_name, shared_column_names)` map.
///
/// Column metadata is stored in a shared [`Arc<Vec<String>>`] so each leaf
/// page only clones an `Arc` instead of copying the full column list.
pub type PageTableMap = HashMap<u32, (String, Arc<Vec<String>>)>;

/// Hard cap on the number of distinct pages visited while building the map.
const MAX_VISITED_PAGES: usize = 1_000_000;
/// Hard cap on the number of WAL frames inspected while building the map.
const MAX_WAL_OVERLAY_FRAMES: usize = 1_000_000;

struct WalPageOverlay {
    file: File,
    page_size: usize,
    latest_offsets: HashMap<u32, u64>,
    committed_db_size: u64,
}

impl WalPageOverlay {
    fn open(db_path: &Path, expected_page_size: u32) -> Option<Self> {
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = Path::new(&wal_os);
        if !wal_path.is_file() {
            return None;
        }
        let mut file = File::open(wal_path).ok()?;
        let len = file.metadata().ok()?.len();
        if len < 32 {
            return None;
        }
        let mut hdr = [0u8; 32];
        file.read_exact(&mut hdr).ok()?;
        let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let big_endian_cksum = match magic {
            0x377f_0682 => false,
            0x377f_0683 => true,
            _ => return None,
        };
        let page_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if page_size != expected_page_size
            || !(512..=65536).contains(&page_size)
            || !page_size.is_power_of_two()
        {
            return None;
        }
        let hdr_salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
        let hdr_salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
        let hdr_s0 = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
        let hdr_s1 = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
        let (calc_s0, calc_s1) =
            crate::recovery::wal_checksum_step(&hdr[..24], big_endian_cksum, 0, 0);
        if calc_s0 != hdr_s0 || calc_s1 != hdr_s1 {
            return None;
        }
        let frame_stride = 24usize + page_size as usize;
        let mut frame_hdr = [0u8; 24];
        let mut payload = vec![0u8; page_size as usize];
        let mut latest_offsets: HashMap<u32, u64> = HashMap::new();
        let mut pending: Vec<(u32, u64)> = Vec::new();
        let mut committed_db_size = 0u64;
        let mut offset = 32u64;
        let mut cksum_s0 = hdr_s0;
        let mut cksum_s1 = hdr_s1;
        let mut frames_read = 0usize;
        while offset + frame_stride as u64 <= len && frames_read < MAX_WAL_OVERLAY_FRAMES {
            file.seek(SeekFrom::Start(offset)).ok()?;
            file.read_exact(&mut frame_hdr).ok()?;
            file.read_exact(&mut payload).ok()?;
            let page_no =
                u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
            let db_size_after_commit =
                u32::from_be_bytes([frame_hdr[4], frame_hdr[5], frame_hdr[6], frame_hdr[7]]);
            let salt1 =
                u32::from_be_bytes([frame_hdr[8], frame_hdr[9], frame_hdr[10], frame_hdr[11]]);
            let salt2 =
                u32::from_be_bytes([frame_hdr[12], frame_hdr[13], frame_hdr[14], frame_hdr[15]]);
            let frame_s0 =
                u32::from_be_bytes([frame_hdr[16], frame_hdr[17], frame_hdr[18], frame_hdr[19]]);
            let frame_s1 =
                u32::from_be_bytes([frame_hdr[20], frame_hdr[21], frame_hdr[22], frame_hdr[23]]);
            if salt1 != hdr_salt1 || salt2 != hdr_salt2 {
                break;
            }
            let (s0_hdr, s1_hdr) = crate::recovery::wal_checksum_step(
                &frame_hdr[..8],
                big_endian_cksum,
                cksum_s0,
                cksum_s1,
            );
            let (s0_all, s1_all) =
                crate::recovery::wal_checksum_step(&payload, big_endian_cksum, s0_hdr, s1_hdr);
            if s0_all != frame_s0 || s1_all != frame_s1 {
                break;
            }
            cksum_s0 = s0_all;
            cksum_s1 = s1_all;
            frames_read += 1;
            if page_no > 0 {
                pending.push((page_no, offset + 24));
            }
            if db_size_after_commit > 0 {
                for (pending_page, payload_offset) in pending.drain(..) {
                    latest_offsets.insert(pending_page, payload_offset);
                }
                committed_db_size = u64::from(db_size_after_commit);
            }
            offset += frame_stride as u64;
        }
        Some(Self {
            file,
            page_size: page_size as usize,
            latest_offsets,
            committed_db_size,
        })
    }

    fn read_page(&mut self, page_no: u32) -> Option<Vec<u8>> {
        let offset = *self.latest_offsets.get(&page_no)?;
        self.file.seek(SeekFrom::Start(offset)).ok()?;
        let mut buf = vec![0u8; self.page_size];
        self.file.read_exact(&mut buf).ok()?;
        Some(buf)
    }
}

fn schedule_child(
    child: u32,
    effective_page_count: u64,
    visited: &HashSet<u32>,
    scheduled: &mut HashSet<u32>,
    queue: &mut VecDeque<u32>,
) {
    if child == 0 || u64::from(child) > effective_page_count {
        return;
    }
    if visited.contains(&child) {
        return;
    }
    if scheduled.insert(child) {
        queue.push_back(child);
    }
}

fn table_column_names(source: &SqliteSource, table: &str) -> Vec<String> {
    let escaped = table.replace('"', "\"\"");
    let sql = format!("PRAGMA table_info(\"{escaped}\")");
    match source.execute_readonly_sql(&sql, 100_000) {
        Ok(result) => result
            .rows
            .iter()
            .filter_map(|row| match row.values.get(1) {
                Some(CellValue::Text(name)) => Some(name.clone()),
                _ => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Hard cap on the number of bytes accepted for a single `sqlite_master`
/// record payload (including overflow pages).
const MAX_SCHEMA_RECORD_BYTES: usize = 1 << 20;
/// Hard cap on overflow page hops for a single schema record.
const MAX_OVERFLOW_PAGES: usize = 65_536;

fn read_page_overlay_first(
    page_no: u32,
    wal_overlay: &mut Option<WalPageOverlay>,
    reader: &SqlitePageReader,
) -> Option<Vec<u8>> {
    if let Some(overlay) = wal_overlay.as_mut() {
        if let Some(page) = overlay.read_page(page_no) {
            return Some(page);
        }
    }
    reader.read_page(page_no).ok().map(|page| page.raw_bytes)
}

#[allow(clippy::too_many_arguments)]
fn read_cell_payload_with_overflow(
    page_raw: &[u8],
    payload_start: usize,
    total_payload: usize,
    usable_page_size: usize,
    reader: &SqlitePageReader,
    wal_overlay: &mut Option<WalPageOverlay>,
    effective_page_count: u64,
    cancel: Option<&AtomicBool>,
) -> Option<Vec<u8>> {
    if total_payload > MAX_SCHEMA_RECORD_BYTES {
        return None;
    }
    if total_payload == 0 {
        return Some(Vec::new());
    }
    if usable_page_size == 0 {
        return None;
    }
    let local_len = crate::recovery::sqlite_local_payload_len(total_payload, usable_page_size);
    let local_end = payload_start.checked_add(local_len)?;
    if local_end > page_raw.len() {
        return None;
    }
    let mut payload = Vec::with_capacity(total_payload);
    payload.extend_from_slice(&page_raw[payload_start..local_end]);
    if payload.len() >= total_payload {
        payload.truncate(total_payload);
        return Some(payload);
    }
    if local_end.checked_add(4)? > page_raw.len() {
        return None;
    }
    let mut next_page = u32::from_be_bytes([
        page_raw[local_end],
        page_raw[local_end + 1],
        page_raw[local_end + 2],
        page_raw[local_end + 3],
    ]);
    let mut seen_overflow = HashSet::new();
    let mut hops = 0usize;
    while payload.len() < total_payload {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return None;
        }
        if next_page == 0 || u64::from(next_page) > effective_page_count {
            return None;
        }
        if !seen_overflow.insert(next_page) {
            return None;
        }
        hops += 1;
        if hops > MAX_OVERFLOW_PAGES {
            return None;
        }
        let overflow_raw = read_page_overlay_first(next_page, wal_overlay, reader)?;
        if overflow_raw.len() < 4 || usable_page_size <= 4 {
            return None;
        }
        let next_ptr = u32::from_be_bytes([
            overflow_raw[0],
            overflow_raw[1],
            overflow_raw[2],
            overflow_raw[3],
        ]);
        let capacity = usable_page_size
            .saturating_sub(4)
            .min(overflow_raw.len().saturating_sub(4));
        if capacity == 0 {
            return None;
        }
        let take = (total_payload - payload.len()).min(capacity);
        payload.extend_from_slice(&overflow_raw[4..4 + take]);
        next_page = next_ptr;
    }
    Some(payload)
}

fn decode_record_raw_values(payload: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let (header_size_u64, header_varint_len) = read_sqlite_varint(payload)?;
    let header_size = usize::try_from(header_size_u64).ok()?;
    if header_size < header_varint_len || header_size > payload.len() {
        return None;
    }
    let mut serials = Vec::new();
    let mut pos = header_varint_len;
    while pos < header_size {
        let (serial, consumed) = read_sqlite_varint(&payload[pos..header_size])?;
        serials.push(serial);
        pos = pos.checked_add(consumed)?;
        if serials.len() > 32 {
            return None;
        }
    }
    if pos != header_size {
        return None;
    }
    let mut cursor = header_size;
    let mut values = Vec::with_capacity(serials.len());
    for serial in serials {
        let len = crate::recovery::serial_type_len(serial)?;
        let end = cursor.checked_add(len)?;
        if end > payload.len() {
            return None;
        }
        values.push((serial, &payload[cursor..end]));
        cursor = end;
    }
    Some(values)
}

struct SqliteMasterRow {
    object_type: String,
    name: String,
    rootpage: i64,
    sql: Option<String>,
}

fn decode_sqlite_master_row(payload: &[u8]) -> Option<SqliteMasterRow> {
    let values = decode_record_raw_values(payload)?;
    let text_of = |idx: usize| -> Option<Option<String>> {
        let (serial, bytes) = values.get(idx)?;
        if *serial == 0 {
            return Some(None);
        }
        if *serial >= 13 && serial % 2 == 1 {
            let text = std::str::from_utf8(bytes).ok()?;
            return Some(Some(text.to_string()));
        }
        None
    };
    let object_type = text_of(0)??;
    let name = text_of(1)??;
    let (root_serial, root_bytes) = values.get(3)?;
    let rootpage = match *root_serial {
        0 => 0,
        1..=6 => crate::recovery::be_signed_bytes(root_bytes),
        8 => 0,
        9 => 1,
        _ => return None,
    };
    let sql = match values.get(4) {
        Some((serial, bytes)) if *serial == 0 => None,
        Some((serial, bytes)) if *serial >= 13 && serial % 2 == 1 => {
            Some(std::str::from_utf8(bytes).ok()?.to_string())
        }
        _ => None,
    };
    Some(SqliteMasterRow {
        object_type,
        name,
        rootpage,
        sql,
    })
}

struct OverlayTableSchema {
    name: String,
    sql: String,
}

fn parse_sqlite_master_overlay(
    reader: &SqlitePageReader,
    wal_overlay: &mut Option<WalPageOverlay>,
    effective_page_count: u64,
    usable_page_size: usize,
    visited: &mut HashSet<u32>,
    cancel: Option<&AtomicBool>,
) -> HashMap<u32, OverlayTableSchema> {
    let mut tables = HashMap::new();
    let mut queue = VecDeque::new();
    let mut scheduled = HashSet::new();
    if effective_page_count >= 1 {
        scheduled.insert(1u32);
        queue.push_back(1u32);
    }
    while let Some(page_no) = queue.pop_front() {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            break;
        }
        if !visited.insert(page_no) {
            continue;
        }
        if visited.len() > MAX_VISITED_PAGES {
            break;
        }
        let Some(page_bytes) = read_page_overlay_first(page_no, wal_overlay, reader) else {
            continue;
        };
        let raw = &page_bytes;
        let hdr_off = if page_no == 1 { 100usize } else { 0usize };
        if raw.len() < hdr_off + 8 {
            continue;
        }
        match raw[hdr_off] {
            0x05 => {
                if raw.len() < hdr_off + 12 {
                    continue;
                }
                let cell_count = u16::from_be_bytes([raw[hdr_off + 3], raw[hdr_off + 4]]) as usize;
                let right_child = u32::from_be_bytes([
                    raw[hdr_off + 8],
                    raw[hdr_off + 9],
                    raw[hdr_off + 10],
                    raw[hdr_off + 11],
                ]);
                schedule_child(
                    right_child,
                    effective_page_count,
                    visited,
                    &mut scheduled,
                    &mut queue,
                );
                let ptr_base = hdr_off + 12;
                for idx in 0..cell_count {
                    let ptr_pos = ptr_base + idx * 2;
                    if ptr_pos + 2 > raw.len() {
                        break;
                    }
                    let cell_off = u16::from_be_bytes([raw[ptr_pos], raw[ptr_pos + 1]]) as usize;
                    if cell_off < hdr_off + 8 || cell_off + 4 > raw.len() {
                        continue;
                    }
                    let left_child = u32::from_be_bytes([
                        raw[cell_off],
                        raw[cell_off + 1],
                        raw[cell_off + 2],
                        raw[cell_off + 3],
                    ]);
                    schedule_child(
                        left_child,
                        effective_page_count,
                        visited,
                        &mut scheduled,
                        &mut queue,
                    );
                }
            }
            0x0d => {
                let cell_count = u16::from_be_bytes([raw[hdr_off + 3], raw[hdr_off + 4]]) as usize;
                let ptr_base = hdr_off + 8;
                for idx in 0..cell_count {
                    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                        return tables;
                    }
                    let ptr_pos = ptr_base + idx * 2;
                    if ptr_pos + 2 > raw.len() {
                        break;
                    }
                    let cell_off = u16::from_be_bytes([raw[ptr_pos], raw[ptr_pos + 1]]) as usize;
                    if cell_off < hdr_off + 8 || cell_off >= raw.len() {
                        continue;
                    }
                    let Some((payload_size, n1)) = read_sqlite_varint(&raw[cell_off..]) else {
                        continue;
                    };
                    let Some(cell_after_payload_size) = cell_off.checked_add(n1) else {
                        continue;
                    };
                    let Some((_rowid, n2)) = read_sqlite_varint(&raw[cell_after_payload_size..])
                    else {
                        continue;
                    };
                    let Some(payload_start) = cell_after_payload_size.checked_add(n2) else {
                        continue;
                    };
                    let Ok(total_payload) = usize::try_from(payload_size) else {
                        continue;
                    };
                    let Some(payload) = read_cell_payload_with_overflow(
                        raw,
                        payload_start,
                        total_payload,
                        usable_page_size,
                        reader,
                        wal_overlay,
                        effective_page_count,
                        cancel,
                    ) else {
                        continue;
                    };
                    let Some(row) = decode_sqlite_master_row(&payload) else {
                        continue;
                    };
                    if row.object_type != "table" || row.rootpage <= 0 {
                        continue;
                    }
                    let Ok(rootpage) = u32::try_from(row.rootpage) else {
                        continue;
                    };
                    if row
                        .name
                        .get(..7)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sqlite_"))
                    {
                        continue;
                    }
                    let Some(sql) = row.sql else {
                        continue;
                    };
                    tables.insert(
                        rootpage,
                        OverlayTableSchema {
                            name: row.name,
                            sql,
                        },
                    );
                }
            }
            _ => {}
        }
    }
    tables
}

/// Build a `page_number -> (table_name, shared_column_names)` map by walking
/// each table's rowid B-Tree from its `sqlite_master` root page through all
/// interior (`0x05`) and leaf (`0x0d`) table pages.
///
/// Uses the committed WAL overlay first when reading pages, and additionally
/// parses `sqlite_master` from the overlay so WAL-only tables in zero-copy
/// `MainOnly` mode get their schema and column names.
pub fn build_page_table_map(
    db_path: &Path,
    source: &SqliteSource,
    cancel: Option<&AtomicBool>,
) -> PageTableMap {
    build_page_table_map_with_pk(db_path, source, cancel).0
}

/// Same as [`build_page_table_map`], also returning
/// `table_name -> integer primary key column indices` for discovered tables.
/// WAL-only tables whose live connection cannot see them get their column
/// names and single-column `INTEGER PRIMARY KEY` index parsed from the
/// `CREATE TABLE` SQL stored in the overlay `sqlite_master`.
pub fn build_page_table_map_with_pk(
    db_path: &Path,
    source: &SqliteSource,
    cancel: Option<&AtomicBool>,
) -> (PageTableMap, HashMap<String, HashSet<usize>>) {
    let mut map = HashMap::new();
    let mut pk_columns = source.integer_primary_key_columns().unwrap_or_default();
    let Ok(reader) = SqlitePageReader::open(db_path) else {
        return (map, pk_columns);
    };
    let mut wal_overlay = WalPageOverlay::open(db_path, reader.header().page_size);
    let effective_page_count = reader.header().page_count.max(
        wal_overlay
            .as_ref()
            .map_or(0, |overlay| overlay.committed_db_size),
    );
    let usable_page_size = usize::try_from(reader.header().page_size)
        .unwrap_or(0)
        .saturating_sub(usize::from(reader.header().reserved_bytes));
    let mut visited = HashSet::new();
    let overlay_tables = if wal_overlay
        .as_ref()
        .is_some_and(|overlay| !overlay.latest_offsets.is_empty())
    {
        parse_sqlite_master_overlay(
            &reader,
            &mut wal_overlay,
            effective_page_count,
            usable_page_size,
            &mut visited,
            cancel,
        )
    } else {
        HashMap::new()
    };
    let overlay_sql_by_name: HashMap<String, String> = overlay_tables
        .values()
        .map(|schema| (schema.name.clone(), schema.sql.clone()))
        .collect();
    struct RootEntry {
        name: String,
        sql: Option<String>,
    }
    let mut roots: HashMap<u32, RootEntry> = HashMap::new();
    if let Ok(source_roots) = source.rootpage_table_map() {
        for (page_no, name) in source_roots {
            roots.insert(page_no, RootEntry { name, sql: None });
        }
    }
    for (page_no, schema) in overlay_tables {
        roots.insert(
            page_no,
            RootEntry {
                name: schema.name,
                sql: Some(schema.sql),
            },
        );
    }
    'tables: for (root_page, entry) in roots {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            break;
        }
        if root_page == 0 || u64::from(root_page) > effective_page_count {
            continue;
        }
        let table_name = entry.name;
        let mut columns = table_column_names(source, &table_name);
        let sql_option: Option<&str> = entry
            .sql
            .as_deref()
            .or_else(|| overlay_sql_by_name.get(&table_name).map(String::as_str));
        let parsed_schema = if columns.is_empty() || !pk_columns.contains_key(&table_name) {
            sql_option.and_then(parse_create_table_schema)
        } else {
            None
        };
        if columns.is_empty() {
            if let Some(parsed) = &parsed_schema {
                columns = parsed.columns.clone();
            }
        }
        if let Some(parsed) = &parsed_schema {
            if !pk_columns.contains_key(&table_name) {
                if let Some(pk_index) = parsed.integer_pk {
                    pk_columns.insert(table_name.clone(), HashSet::from([pk_index]));
                }
            }
        }
        let columns = Arc::new(columns);
        let mut queue = VecDeque::new();
        let mut scheduled = HashSet::new();
        scheduled.insert(root_page);
        queue.push_back(root_page);
        while let Some(page_no) = queue.pop_front() {
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                break 'tables;
            }
            if !visited.insert(page_no) {
                continue;
            }
            if visited.len() > MAX_VISITED_PAGES {
                break 'tables;
            }
            let Some(page_bytes) = read_page_overlay_first(page_no, &mut wal_overlay, &reader)
            else {
                continue;
            };
            let raw = &page_bytes;
            let hdr_off = if page_no == 1 { 100usize } else { 0usize };
            if raw.len() < hdr_off + 8 {
                continue;
            }
            match raw[hdr_off] {
                0x0d => {
                    map.insert(page_no, (table_name.clone(), Arc::clone(&columns)));
                }
                0x05 => {
                    if raw.len() < hdr_off + 12 {
                        continue;
                    }
                    let cell_count =
                        u16::from_be_bytes([raw[hdr_off + 3], raw[hdr_off + 4]]) as usize;
                    let right_child = u32::from_be_bytes([
                        raw[hdr_off + 8],
                        raw[hdr_off + 9],
                        raw[hdr_off + 10],
                        raw[hdr_off + 11],
                    ]);
                    schedule_child(
                        right_child,
                        effective_page_count,
                        &visited,
                        &mut scheduled,
                        &mut queue,
                    );
                    let ptr_base = hdr_off + 12;
                    for idx in 0..cell_count {
                        let ptr_pos = ptr_base + idx * 2;
                        if ptr_pos + 2 > raw.len() {
                            break;
                        }
                        let cell_off =
                            u16::from_be_bytes([raw[ptr_pos], raw[ptr_pos + 1]]) as usize;
                        if cell_off < hdr_off + 8 || cell_off + 4 > raw.len() {
                            continue;
                        }
                        let left_child = u32::from_be_bytes([
                            raw[cell_off],
                            raw[cell_off + 1],
                            raw[cell_off + 2],
                            raw[cell_off + 3],
                        ]);
                        schedule_child(
                            left_child,
                            effective_page_count,
                            &visited,
                            &mut scheduled,
                            &mut queue,
                        );
                    }
                }
                _ => {}
            }
        }
    }
    (map, pk_columns)
}

struct ParsedTableSchema {
    columns: Vec<String>,
    integer_pk: Option<usize>,
}

fn sql_skip_quoted(bytes: &[u8], start: usize) -> usize {
    match bytes.get(start).copied() {
        Some(quote @ (b'"' | b'\'' | b'`')) => {
            let mut i = start + 1;
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    return i + 1;
                }
                i += 1;
            }
            bytes.len()
        }
        Some(b'[') => {
            let mut i = start + 1;
            while i < bytes.len() {
                if bytes[i] == b']' {
                    return i + 1;
                }
                i += 1;
            }
            bytes.len()
        }
        _ => start.saturating_add(1).min(bytes.len()),
    }
}

fn sql_skip_comment(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) == Some(&b'-') && bytes.get(i + 1) == Some(&b'-') {
        let mut j = i + 2;
        while j < bytes.len() && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if bytes.get(i) == Some(&b'/') && bytes.get(i + 1) == Some(&b'*') {
        let mut j = i + 2;
        while j + 1 < bytes.len() {
            if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                return Some(j + 2);
            }
            j += 1;
        }
        return Some(bytes.len());
    }
    None
}

fn parse_sql_identifier(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let first = *bytes.first()?;
    match first {
        b'"' | b'`' => {
            let quote = first;
            let mut out = String::new();
            let mut i = 1usize;
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        out.push(quote as char);
                        i += 2;
                        continue;
                    }
                    return Some((out, i + 1));
                }
                let ch = s[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
            None
        }
        b'[' => {
            let mut i = 1usize;
            while i < bytes.len() {
                if bytes[i] == b']' {
                    return Some((s[1..i].to_string(), i + 1));
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut end = 0usize;
            for (idx, ch) in s.char_indices() {
                let ok = ch.is_alphanumeric() || ch == '_' || ch == '$' || !ch.is_ascii();
                if !ok {
                    break;
                }
                end = idx + ch.len_utf8();
            }
            if end == 0 {
                None
            } else {
                Some((s[..end].to_string(), end))
            }
        }
    }
}

#[derive(Clone, Copy)]
struct SqlWord<'a> {
    text: &'a str,
    start: usize,
}

fn top_level_sql_words(s: &str) -> Vec<SqlWord<'_>> {
    let bytes = s.as_bytes();
    let mut words = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        if let Some(next) = sql_skip_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'"' | b'\'' | b'`' | b'[' => {
                i = sql_skip_quoted(bytes, i);
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                words.push(SqlWord {
                    text: &s[start..i],
                    start,
                });
            }
            _ => i += 1,
        }
    }
    words
}

fn is_column_constraint_keyword(word: &str) -> bool {
    [
        "CONSTRAINT",
        "PRIMARY",
        "NOT",
        "NULL",
        "UNIQUE",
        "CHECK",
        "DEFAULT",
        "COLLATE",
        "REFERENCES",
        "GENERATED",
        "AS",
    ]
    .iter()
    .any(|keyword| word.eq_ignore_ascii_case(keyword))
}

fn sql_skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next) = sql_skip_comment(bytes, i) {
            i = next;
            continue;
        }
        break;
    }
    i
}

fn sql_read_bare_word(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    if end == start {
        return None;
    }
    Some((s[start..end].to_string(), end))
}

/// Parse a table-level single-column `PRIMARY KEY (...)` constraint and
/// return the referenced column name when it is eligible to be a rowid alias
/// (single column, not `DESC`). Composite keys and `DESC` keys return `None`.
fn parse_table_level_primary_key_column(item: &str) -> Option<String> {
    let bytes = item.as_bytes();
    let mut i = sql_skip_ws_and_comments(bytes, 0);
    let first = *bytes.get(i)?;
    if matches!(first, b'"' | b'\'' | b'`' | b'[') {
        return None;
    }
    let (first_word, after_first) = sql_read_bare_word(item, i)?;
    let from_constraint = if first_word.eq_ignore_ascii_case("CONSTRAINT") {
        i = sql_skip_ws_and_comments(bytes, after_first);
        let rest = item.get(i..)?;
        let (_constraint_name, consumed) = parse_sql_identifier(rest)?;
        if consumed == 0 {
            return None;
        }
        i = sql_skip_ws_and_comments(bytes, i.checked_add(consumed)?);
        true
    } else if first_word.eq_ignore_ascii_case("PRIMARY") {
        i = sql_skip_ws_and_comments(bytes, after_first);
        false
    } else {
        return None;
    };
    let (word, after_word) = sql_read_bare_word(item, i)?;
    if from_constraint {
        if !word.eq_ignore_ascii_case("PRIMARY") {
            return None;
        }
        i = sql_skip_ws_and_comments(bytes, after_word);
        let (key_word, after_key) = sql_read_bare_word(item, i)?;
        if !key_word.eq_ignore_ascii_case("KEY") {
            return None;
        }
        i = sql_skip_ws_and_comments(bytes, after_key);
    } else {
        if !word.eq_ignore_ascii_case("KEY") {
            return None;
        }
        i = sql_skip_ws_and_comments(bytes, after_word);
    }
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let open = i;
    let mut depth = 0usize;
    let mut j = open;
    let mut close = None;
    while j < bytes.len() {
        match bytes[j] {
            b'"' | b'\'' | b'`' | b'[' => {
                j = sql_skip_quoted(bytes, j);
            }
            b'(' => {
                depth += 1;
                j += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(j);
                    break;
                }
                j += 1;
            }
            _ => j += 1,
        }
    }
    let close = close?;
    let inner = item.get(open + 1..close)?.trim();
    if inner.is_empty() {
        return None;
    }
    // Composite primary key lists are not rowid aliases.
    let inner_bytes = inner.as_bytes();
    let mut k = 0usize;
    while k < inner_bytes.len() {
        match inner_bytes[k] {
            b'"' | b'\'' | b'`' | b'[' => {
                k = sql_skip_quoted(inner_bytes, k);
            }
            b',' | b'(' | b')' => return None,
            _ => k += 1,
        }
    }
    let (column_name, consumed) = parse_sql_identifier(inner)?;
    if column_name.is_empty() || consumed == 0 {
        return None;
    }
    let remainder = inner.get(consumed..)?.trim();
    if remainder.is_empty() || remainder.eq_ignore_ascii_case("ASC") {
        Some(column_name)
    } else {
        None
    }
}

/// Parse a `CREATE TABLE ...` statement to extract column names (in
/// declaration order) and the single-column `INTEGER PRIMARY KEY` index.
fn parse_create_table_schema(sql: &str) -> Option<ParsedTableSchema> {
    let bytes = sql.as_bytes();
    let mut open_paren = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = sql_skip_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'"' | b'\'' | b'`' | b'[' => {
                i = sql_skip_quoted(bytes, i);
            }
            b'(' => {
                open_paren = Some(i);
                break;
            }
            _ => i += 1,
        }
    }
    let open = open_paren?;
    let mut depth = 1usize;
    let mut item_start = open + 1;
    let mut items: Vec<&str> = Vec::new();
    let mut close_paren = None;
    let mut j = open + 1;
    while j < bytes.len() {
        if let Some(next) = sql_skip_comment(bytes, j) {
            j = next;
            continue;
        }
        match bytes[j] {
            b'"' | b'\'' | b'`' | b'[' => {
                j = sql_skip_quoted(bytes, j);
            }
            b'(' => {
                depth += 1;
                j += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    items.push(&sql[item_start..j]);
                    close_paren = Some(j);
                    break;
                }
                j += 1;
            }
            b',' if depth == 1 => {
                items.push(&sql[item_start..j]);
                item_start = j + 1;
                j += 1;
            }
            _ => j += 1,
        }
    }
    let close_paren = close_paren?;
    let mut columns = Vec::new();
    let mut column_types_integer = Vec::new();
    let mut integer_pk = None;
    let mut table_pk_column: Option<String> = None;
    for raw_item in items {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some(pk_column) = parse_table_level_primary_key_column(item) {
            if table_pk_column.is_none() {
                table_pk_column = Some(pk_column);
            }
            continue;
        }
        let item_bytes = item.as_bytes();
        let first = item_bytes[0];
        if !matches!(first, b'"' | b'`' | b'[') {
            let mut end = 0usize;
            while end < item_bytes.len()
                && (item_bytes[end].is_ascii_alphabetic() || item_bytes[end] == b'_')
            {
                end += 1;
            }
            if end > 0 {
                let word = &item[..end];
                if ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"]
                    .iter()
                    .any(|keyword| word.eq_ignore_ascii_case(keyword))
                {
                    continue;
                }
            }
        }
        let (name, consumed) = parse_sql_identifier(item)?;
        if name.is_empty() || consumed > item.len() {
            return None;
        }
        let rest = item[consumed..].trim_start();
        let words = top_level_sql_words(rest);
        let type_end = words
            .iter()
            .find(|word| is_column_constraint_keyword(word.text))
            .map(|word| word.start)
            .unwrap_or(rest.len());
        let type_text = rest[..type_end].trim();
        let type_is_integer = type_text.eq_ignore_ascii_case("INTEGER");
        let has_primary_key = words.windows(2).any(|pair| {
            pair[0].text.eq_ignore_ascii_case("PRIMARY") && pair[1].text.eq_ignore_ascii_case("KEY")
        });
        let index = columns.len();
        columns.push(name);
        column_types_integer.push(type_is_integer);
        if type_is_integer && has_primary_key && integer_pk.is_none() {
            integer_pk = Some(index);
        }
    }
    if columns.is_empty() {
        return None;
    }
    let trailing = &sql[close_paren + 1..];
    let trailing_words: Vec<&str> = top_level_sql_words(trailing)
        .into_iter()
        .map(|word| word.text)
        .collect();
    if trailing_words.windows(2).any(|pair| {
        pair[0].eq_ignore_ascii_case("WITHOUT") && pair[1].eq_ignore_ascii_case("ROWID")
    }) {
        integer_pk = None;
    } else if integer_pk.is_none() {
        if let Some(pk_column) = table_pk_column {
            if let Some(index) = columns
                .iter()
                .position(|name| name.eq_ignore_ascii_case(&pk_column))
            {
                if column_types_integer.get(index).copied().unwrap_or(false) {
                    integer_pk = Some(index);
                }
            }
        }
    }
    Some(ParsedTableSchema {
        columns,
        integer_pk,
    })
}

/// True when this binary was compiled with the `sqlcipher` feature enabled.
pub const SQLCIPHER_ENABLED: bool = cfg!(feature = "sqlcipher");

/// Built-in SQLCipher parameter presets for common forensic targets.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SqlCipherPreset {
    pub id: &'static str,
    pub label_zh: &'static str,
    pub cipher_compatibility: Option<u32>,
    pub cipher_page_size: Option<u32>,
    pub kdf_iter: Option<u32>,
    pub raw_hex_key: bool,
    pub notes_zh: &'static str,
}

/// Return built-in SQLCipher presets (SQLCipher 4, SQLCipher 3, Android WeChat, PC/NTQQ).
pub fn sqlcipher_presets() -> Vec<SqlCipherPreset> {
    vec![
        SqlCipherPreset {
            id: "sqlcipher4",
            label_zh: "SQLCipher 4 默认",
            cipher_compatibility: Some(4),
            cipher_page_size: Some(4096),
            kdf_iter: Some(256_000),
            raw_hex_key: false,
            notes_zh: "HMAC-SHA512 / PBKDF2-SHA512 / 4096 页大小",
        },
        SqlCipherPreset {
            id: "sqlcipher3",
            label_zh: "SQLCipher 3 兼容",
            cipher_compatibility: Some(3),
            cipher_page_size: Some(1024),
            kdf_iter: Some(64_000),
            raw_hex_key: false,
            notes_zh: "HMAC-SHA1 / PBKDF2-SHA1 / 1024 页大小",
        },
        SqlCipherPreset {
            id: "wechat_android",
            label_zh: "微信 Android (EnMicroMsg.db)",
            cipher_compatibility: Some(3),
            cipher_page_size: Some(1024),
            kdf_iter: Some(64_000),
            raw_hex_key: false,
            notes_zh: "配合 wechat-key-helper 推导 7 位 MD5 口令",
        },
        SqlCipherPreset {
            id: "wechat_pc_raw",
            label_zh: "微信 PC / 原始 32B Hex 密钥",
            cipher_compatibility: Some(3),
            cipher_page_size: Some(4096),
            kdf_iter: Some(64_000),
            raw_hex_key: true,
            notes_zh: "64 位十六进制 raw key（PRAGMA key = \"x'...'\"）",
        },
    ]
}

use forensic_db_service::ServiceError;
use rusqlite::ErrorCode;

/// Map a `rusqlite` error into the service error contract without leaking
/// panics or raw internal SQLite state.
pub(crate) fn map_sqlite_error(context: &str, error: rusqlite::Error) -> ServiceError {
    if let rusqlite::Error::SqliteFailure(inner, _) = &error {
        match inner.code {
            ErrorCode::OperationInterrupted | ErrorCode::OperationAborted => {
                return ServiceError::Cancelled(format!("{context}: {error}"));
            }
            ErrorCode::ReadOnly
            | ErrorCode::PermissionDenied
            | ErrorCode::AuthorizationForStatementDenied => {
                return ServiceError::PermissionDenied(format!("{context}: {error}"));
            }
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => {
                return ServiceError::Corrupt(format!("{context}: {error}"));
            }
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
                return ServiceError::Busy(format!("{context}: {error}"));
            }
            ErrorCode::CannotOpen => {
                return ServiceError::Io(format!("{context}: {error}"));
            }
            _ => {}
        }
    }
    ServiceError::Internal(format!("{context}: {error}"))
}

#[cfg(test)]
mod tests;
