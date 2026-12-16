//! Pure-Rust SQLite deleted/unallocated record carving engine.
//!
//! Scans strictly read-only across:
//! - Leaf Table B-Tree (`0x0d`) unallocated gaps between cell pointers and cell content
//! - Intra-page freeblock chains
//! - Database freelist trunk and leaf pages
//! - Companion `-wal` frames (if present)
//!
//! Extracts printable UTF-8 (including CJK) and ASCII runs.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use forensic_db_model::{DeletedStatus, PageAccess};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::page::SqlitePageReader;

/// A carved fragment from SQLite unallocated space, freeblocks, freelist, or WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RecoveredFragment {
    pub page_number: u32,
    pub file_offset: u64,
    pub len: u32,
    pub status: DeletedStatus,
    pub region_kind: String,
    pub text_preview: String,
    pub raw_hex: String,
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

/// Extract printable UTF-8 (including CJK) / ASCII runs (>= 4 bytes) from an unallocated slice.
fn carve_printable_runs(
    slice: &[u8],
    base_offset: u64,
    page_number: u32,
    status: DeletedStatus,
    region_kind: &str,
    out: &mut Vec<RecoveredFragment>,
    max_total: usize,
) {
    let mut i = 0usize;
    while i < slice.len() && out.len() < max_total {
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
                    out.push(RecoveredFragment {
                        page_number,
                        file_offset: base_offset + start as u64,
                        len: run.len() as u32,
                        status,
                        region_kind: region_kind.to_string(),
                        text_preview: text.chars().take(160).collect(),
                        raw_hex: to_hex_preview(run, 32),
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

fn scan_companion_wal(
    db_path: &Path,
    max_frames: usize,
    max_results: usize,
    results: &mut Vec<RecoveredFragment>,
) {
    if results.len() >= max_results {
        return;
    }
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = Path::new(&wal_os);
    if !wal_path.is_file() {
        return;
    }
    let Ok(mut file) = File::open(wal_path) else {
        return;
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return;
    };
    if len < 32 {
        return;
    }
    let mut hdr = [0u8; 32];
    if file.read_exact(&mut hdr).is_err() {
        return;
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != 0x377f_0682 && magic != 0x377f_0683 {
        return;
    }
    let page_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return;
    }
    let frame_stride = 24usize + page_size;
    let mut frame_buf = vec![0u8; frame_stride];
    let mut offset = 32u64;
    let mut scanned = 0usize;

    while offset + (frame_stride as u64) <= len
        && scanned < max_frames
        && results.len() < max_results
    {
        if file.seek(SeekFrom::Start(offset)).is_err() || file.read_exact(&mut frame_buf).is_err() {
            break;
        }
        let page_no = u32::from_be_bytes([frame_buf[0], frame_buf[1], frame_buf[2], frame_buf[3]]);
        let payload = &frame_buf[24..];
        carve_printable_runs(
            payload,
            offset + 24,
            page_no,
            DeletedStatus::WalOldFrame,
            "WalFrame",
            results,
            max_results,
        );
        offset += frame_stride as u64;
        scanned += 1;
    }
}

/// Scan up to `max_pages` pages of a SQLite database (plus companion `-wal` frames)
/// read-only for deleted / unallocated UTF-8 and ASCII fragments.
pub fn recover_deleted_fragments(
    path: &Path,
    max_pages: u32,
    max_results: usize,
) -> Result<Vec<RecoveredFragment>, String> {
    let reader = SqlitePageReader::open(path)?;
    let header = reader.header().clone();
    let page_budget = max_pages.max(1);
    let total_pages = (header.page_count.min(u64::from(page_budget))) as u32;
    let (freelist_trunks, freelist_leaves) =
        collect_freelist_pages(&reader, header.freelist_trunk_page, page_budget);
    let mut results = Vec::new();

    for page_no in 1..=total_pages {
        if results.len() >= max_results {
            break;
        }
        let Ok(page) = reader.read_page(page_no) else {
            continue;
        };
        let raw = &page.raw_bytes;
        let page_base = page.summary.offset;
        let hdr_off = if page_no == 1 { 100usize } else { 0usize };
        if raw.len() < hdr_off + 8 {
            continue;
        }

        // 1. Freelist trunk / leaf pages
        if freelist_trunks.contains(&page_no) {
            carve_printable_runs(
                raw,
                page_base,
                page_no,
                DeletedStatus::Deleted,
                "FreelistTrunk",
                &mut results,
                max_results,
            );
            continue;
        }
        if freelist_leaves.contains(&page_no) {
            carve_printable_runs(
                raw,
                page_base,
                page_no,
                DeletedStatus::Deleted,
                "FreelistLeaf",
                &mut results,
                max_results,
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
                );
            }

            // Walk freeblock linked list safely (guard against cycles)
            let mut fb = first_freeblock;
            let mut hops = 0usize;
            while fb >= hdr_off + 8
                && fb + 4 <= raw.len()
                && hops < 1024
                && results.len() < max_results
            {
                let next_fb = u16::from_be_bytes([raw[fb], raw[fb + 1]]) as usize;
                let fb_len = u16::from_be_bytes([raw[fb + 2], raw[fb + 3]]) as usize;
                let fb_end = fb.saturating_add(fb_len).min(raw.len());
                if fb_end > fb + 4 {
                    carve_printable_runs(
                        &raw[fb + 4..fb_end],
                        page_base + (fb + 4) as u64,
                        page_no,
                        DeletedStatus::Deleted,
                        "Freeblock",
                        &mut results,
                        max_results,
                    );
                }
                if next_fb == 0 || next_fb <= fb {
                    break;
                }
                fb = next_fb;
                hops += 1;
            }
        }
    }

    // 3. Companion `-wal` frames
    scan_companion_wal(path, page_budget as usize, max_results, &mut results);

    Ok(results)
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
        let recovered = recover_deleted_fragments(tmp.path(), 64, 100).unwrap();
        assert!(
            recovered
                .iter()
                .any(|f| f.text_preview.contains("DELETED_FORENSIC_MARKER_987654")),
            "expected ASCII deleted marker, got: {recovered:?}"
        );
        assert!(
            recovered
                .iter()
                .any(|f| f.text_preview.contains("已删除中文取证标记测试")),
            "expected UTF-8 CJK deleted marker, got: {recovered:?}"
        );
    }

    #[test]
    fn recovers_fragments_from_companion_wal_frames() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wal_rec.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT);
             INSERT INTO logs (msg) VALUES ('WAL_FRAME_ONLY_MARKER_7788');",
        )
        .unwrap();
        let recovered = recover_deleted_fragments(&db_path, 64, 100).unwrap();
        assert!(
            recovered
                .iter()
                .any(|f| f.region_kind == "WalFrame" && f.text_preview.contains("WAL_FRAME_ONLY_MARKER_7788")),
            "expected WAL frame fragment, got: {recovered:?}"
        );
        drop(conn);
    }
}
