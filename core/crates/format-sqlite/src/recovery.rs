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
    pub wal_frames_scanned: u32,
    pub wal_old_frames_scanned: u32,
    pub wal_truncated: bool,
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
) {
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

/// SQLite WAL cumulative checksum update over an 8-byte-aligned slice.
fn wal_checksum_step(data: &[u8], big_endian: bool, mut s0: u32, mut s1: u32) -> (u32, u32) {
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
fn scan_superseded_wal_frames(
    db_path: &Path,
    max_frames: usize,
    max_results: usize,
    results: &mut Vec<RecoveredFragment>,
    truncated_results: &mut bool,
) -> WalScanStats {
    let empty = WalScanStats {
        frames_total: 0,
        frames_scanned: 0,
        old_frames_scanned: 0,
        wal_truncated: false,
    };
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = Path::new(&wal_os);
    if !wal_path.is_file() {
        return empty;
    }
    let Ok(mut file) = File::open(wal_path) else {
        return empty;
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return empty;
    };
    if len < 32 {
        return empty;
    }
    let mut hdr = [0u8; 32];
    if file.read_exact(&mut hdr).is_err() {
        return empty;
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let big_endian_cksum = match magic {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return empty,
    };
    let page_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return empty;
    }
    let hdr_salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let hdr_salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let hdr_s0 = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let hdr_s1 = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
    let (calc_hdr_s0, calc_hdr_s1) = wal_checksum_step(&hdr[..24], big_endian_cksum, 0, 0);
    if calc_hdr_s0 != hdr_s0 || calc_hdr_s1 != hdr_s1 {
        return empty;
    }

    let frame_stride = 24usize + page_size;
    let total_physical_frames = ((len - 32) / frame_stride as u64).min(u64::from(u32::MAX)) as u32;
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
        if *truncated_results {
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
        carve_printable_runs(
            &payload,
            *frame_offset + 24,
            *page_no,
            DeletedStatus::WalOldFrame,
            "WalOldFrame",
            results,
            max_results,
            truncated_results,
        );
    }

    WalScanStats {
        frames_total: total_physical_frames,
        frames_scanned,
        old_frames_scanned: old_scanned,
        wal_truncated,
    }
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
    let mut truncated_results = false;
    let mut pages_scanned = 0u32;
    let mut freelist_trunks_scanned = 0u32;
    let mut freelist_leaves_scanned = 0u32;

    for page_no in 1..=scan_limit {
        if truncated_results {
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
                &mut truncated_results,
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
                );
            }

            // Walk freeblock linked list safely (guard against cycles)
            let mut fb = first_freeblock;
            let mut hops = 0usize;
            while fb >= hdr_off + 8
                && fb + 4 <= raw.len()
                && hops < 1024
                && !truncated_results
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
                        &mut truncated_results,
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
    let wal_stats = scan_superseded_wal_frames(
        path,
        page_budget as usize,
        max_results,
        &mut results,
        &mut truncated_results,
    );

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
        assert!(exact_n >= 2, "expected at least 2 recovered fragments, got {exact_n}");

        let at_exact = recover_deleted_report(&db_path, 64, exact_n).unwrap();
        assert_eq!(at_exact.fragments.len(), exact_n);
        assert!(
            !at_exact.truncated_results,
            "exact match with max_results and no more fragments must NOT set truncated_results=true"
        );

        let below_exact = recover_deleted_report(&db_path, 64, exact_n - 1).unwrap();
        assert_eq!(below_exact.fragments.len(), exact_n - 1);
        assert!(
            below_exact.truncated_results,
            "having more fragments beyond max_results must set truncated_results=true"
        );
        drop(conn);
    }
}
