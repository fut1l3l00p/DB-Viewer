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
//! coverage and truncation metadata via [`RecoveryReport`].

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use forensic_db_model::{DeletedStatus, PageAccess};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::page::SqlitePageReader;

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
}

/// Structured deleted-record recovery result with explicit coverage and truncation stats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct RecoveryReport {
    pub pages_scanned: u32,
    pub total_pages: u64,
    pub freelist_trunks_scanned: u32,
    pub freelist_leaves_scanned: u32,
    pub wal_frames_total: u32,
    pub wal_old_frames_scanned: u32,
    pub truncated_pages: bool,
    pub truncated_results: bool,
    pub fragments: Vec<RecoveredFragment>,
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

/// Scan only superseded (overwritten) WAL frames in `<db_path>-wal`.
///
/// The latest frame for each `page_no` represents the live committed page image
/// and is intentionally skipped so live WAL rows are never misclassified as deleted.
fn scan_superseded_wal_frames(
    db_path: &Path,
    max_frames: usize,
    max_results: usize,
    results: &mut Vec<RecoveredFragment>,
) -> (u32, u32) {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = Path::new(&wal_os);
    if !wal_path.is_file() {
        return (0, 0);
    }
    let Ok(mut file) = File::open(wal_path) else {
        return (0, 0);
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return (0, 0);
    };
    if len < 32 {
        return (0, 0);
    }
    let mut hdr = [0u8; 32];
    if file.read_exact(&mut hdr).is_err() {
        return (0, 0);
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != 0x377f_0682 && magic != 0x377f_0683 {
        return (0, 0);
    }
    let page_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return (0, 0);
    }
    let frame_stride = 24usize + page_size;

    // Pass 1: index frame headers to find the latest frame index per page_no.
    let mut frames: Vec<(usize, u32, u64)> = Vec::new();
    let mut latest_idx_by_page: HashMap<u32, usize> = HashMap::new();
    let mut frame_hdr = [0u8; 24];
    let mut offset = 32u64;
    let mut idx = 0usize;
    while offset + (frame_stride as u64) <= len && idx < max_frames {
        if file.seek(SeekFrom::Start(offset)).is_err() || file.read_exact(&mut frame_hdr).is_err() {
            break;
        }
        let page_no = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        if page_no > 0 {
            frames.push((idx, page_no, offset));
            latest_idx_by_page.insert(page_no, idx);
        }
        offset += frame_stride as u64;
        idx += 1;
    }

    // Pass 2: carve ONLY frames whose page_no has a strictly newer frame in the WAL.
    let mut payload = vec![0u8; page_size];
    let mut old_scanned = 0u32;
    for (frame_idx, page_no, frame_offset) in &frames {
        if results.len() >= max_results {
            break;
        }
        if latest_idx_by_page.get(page_no) == Some(frame_idx) {
            continue; // Latest live frame for this page — do NOT classify as deleted.
        }
        if file.seek(SeekFrom::Start(*frame_offset + 24)).is_err()
            || file.read_exact(&mut payload).is_err()
        {
            break;
        }
        old_scanned += 1;
        carve_printable_runs(
            &payload,
            *frame_offset + 24,
            *page_no,
            DeletedStatus::WalOldFrame,
            "WalOldFrame",
            results,
            max_results,
        );
    }
    (frames.len() as u32, old_scanned)
}

/// Scan up to `max_pages` pages of a SQLite database (plus superseded `-wal` frames)
/// and return a structured [`RecoveryReport`] with coverage and truncation metadata.
pub fn recover_deleted_report(
    path: &Path,
    max_pages: u32,
    max_results: usize,
) -> Result<RecoveryReport, String> {
    let reader = SqlitePageReader::open(path)?;
    let header = reader.header().clone();
    let page_budget = max_pages.max(1);
    let total_pages = header.page_count;
    let scan_limit = (total_pages.min(u64::from(page_budget))) as u32;
    let truncated_pages = total_pages > u64::from(page_budget);
    let (freelist_trunks, freelist_leaves) =
        collect_freelist_pages(&reader, header.freelist_trunk_page, page_budget);
    let mut results = Vec::new();
    let mut pages_scanned = 0u32;
    let mut freelist_trunks_scanned = 0u32;
    let mut freelist_leaves_scanned = 0u32;

    for page_no in 1..=scan_limit {
        if results.len() >= max_results {
            break;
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

    // 3. Superseded companion `-wal` frames only (never live latest WAL frames)
    let (wal_frames_total, wal_old_frames_scanned) =
        scan_superseded_wal_frames(path, page_budget as usize, max_results, &mut results);

    let truncated_results = results.len() >= max_results;
    Ok(RecoveryReport {
        pages_scanned,
        total_pages,
        freelist_trunks_scanned,
        freelist_leaves_scanned,
        wal_frames_total,
        wal_old_frames_scanned,
        truncated_pages,
        truncated_results,
        fragments: results,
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
}
