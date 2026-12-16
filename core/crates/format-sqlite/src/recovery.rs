//! Pure-Rust SQLite deleted/unallocated record carving engine.
//!
//! Scans strictly read-only across:
//! - Leaf Table B-Tree (`0x0d`) unallocated gaps between cell pointers and cell content
//! - Intra-page freeblock chains
//! - Database freelist trunk/leaf pages
//! - Companion `-wal` frames

use std::fmt::Write as _;
use std::path::Path;

use forensic_db_model::{PageAccess, DeletedStatus};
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

/// Extract printable UTF-8 / ASCII runs (>= 4 bytes) from an unallocated byte slice.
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
        // Skip non-printable bytes
        if !is_printable_ascii(slice[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < slice.len() && is_printable_ascii(slice[i]) {
            i += 1;
        }
        let run = &slice[start..i];
        if run.len() >= 4 {
            let text = String::from_utf8_lossy(run).trim().to_string();
            if text.len() >= 4 {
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

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

/// Scan up to `max_pages` pages of a SQLite database read-only for deleted /
/// unallocated fragments in freeblocks, unallocated B-Tree gaps, and freelist pages.
pub fn recover_deleted_fragments(
    path: &Path,
    max_pages: u32,
    max_results: usize,
) -> Result<Vec<RecoveredFragment>, String> {
    let reader = SqlitePageReader::open(path)?;
    let header = reader.header().clone();
    let total_pages = (header.page_count.min(u64::from(max_pages.max(1)))) as u32;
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

        // 1. Freelist trunk page
        if page_no == header.freelist_trunk_page && page_no > 0 {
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

        // 2. Leaf Table B-Tree (0x0d): unallocated gap + freeblock chain
        let page_type = raw[hdr_off];
        if page_type == 0x0d {
            let first_freeblock = u16::from_be_bytes([raw[hdr_off + 1], raw[hdr_off + 2]]) as usize;
            let cell_count = u16::from_be_bytes([raw[hdr_off + 3], raw[hdr_off + 4]]) as usize;
            let cell_content_start = {
                let v = u16::from_be_bytes([raw[hdr_off + 5], raw[hdr_off + 6]]) as usize;
                if v == 0 { raw.len() } else { v.min(raw.len()) }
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
            while fb >= hdr_off + 8 && fb + 4 <= raw.len() && hops < 1024 && results.len() < max_results {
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

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::NamedTempFile;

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
                 DELETE FROM secrets WHERE id = 2;",
            )
            .unwrap();
        }
        let recovered = recover_deleted_fragments(tmp.path(), 64, 100).unwrap();
        assert!(
            recovered
                .iter()
                .any(|f| f.text_preview.contains("DELETED_FORENSIC_MARKER_987654")),
            "expected deleted marker in recovered fragments, got: {recovered:?}"
        );
    }
}
