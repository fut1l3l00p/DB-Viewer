//! Pure-Rust low-level SQLite page, header, freelist and WAL frame reader.
//!
//! Operates strictly on read-only file handles without invoking the C SQLite
//! engine, exposing `PageAccess` for Hex inspection, offset lookup, and future
//! deleted-record recovery.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use forensic_db_model::{PageAccess, PageData, PageSummary};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Parsed fields from the 100-byte SQLite database file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteHeaderInfo {
    pub page_size: u32,
    pub page_count: u64,
    pub freelist_trunk_page: u32,
    pub freelist_page_count: u32,
    pub text_encoding: u32,
    pub user_version: u32,
    pub application_id: u32,
}

/// Summary of a single WAL frame in a companion `-wal` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalFrameSummary {
    pub frame_index: u32,
    pub page_number: u32,
    pub db_size_after_commit: u32,
    pub is_commit: bool,
    pub offset: u64,
}

/// Pure-Rust read-only page reader over a SQLite main database file.
pub struct SqlitePageReader {
    path: PathBuf,
    file_len: u64,
    header: SqliteHeaderInfo,
}

impl SqlitePageReader {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)
            .map_err(|e| format!("failed to open sqlite file for page access: {e}"))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("failed to stat sqlite file: {e}"))?
            .len();
        if file_len < 100 {
            return Err("file too small to contain SQLite 100-byte header".to_string());
        }
        let mut hdr = [0u8; 100];
        file.read_exact(&mut hdr)
            .map_err(|e| format!("failed to read SQLite header: {e}"))?;
        if &hdr[..16] != SQLITE_MAGIC {
            return Err("missing SQLite format 3 magic".to_string());
        }
        let raw_ps = u16::from_be_bytes([hdr[16], hdr[17]]);
        let page_size: u32 = if raw_ps == 1 {
            65536
        } else if raw_ps >= 512 && raw_ps.is_power_of_two() {
            u32::from(raw_ps)
        } else {
            return Err(format!("invalid SQLite page size: {raw_ps}"));
        };
        let header_pages = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]) as u64;
        let physical_pages = file_len / u64::from(page_size);
        let page_count = if header_pages > 0 {
            header_pages.min(physical_pages.max(1))
        } else {
            physical_pages
        };
        let freelist_trunk_page = u32::from_be_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
        let freelist_page_count = u32::from_be_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
        let text_encoding = u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]);
        let user_version = u32::from_be_bytes([hdr[60], hdr[61], hdr[62], hdr[63]]);
        let application_id = u32::from_be_bytes([hdr[68], hdr[69], hdr[70], hdr[71]]);

        Ok(Self {
            path,
            file_len,
            header: SqliteHeaderInfo {
                page_size,
                page_count,
                freelist_trunk_page,
                freelist_page_count,
                text_encoding,
                user_version,
                application_id,
            },
        })
    }

    pub fn header(&self) -> &SqliteHeaderInfo {
        &self.header
    }

    /// Read WAL frame summaries from a companion `-wal` file if present.
    pub fn list_wal_frames(wal_path: &Path, limit: usize) -> Result<Vec<WalFrameSummary>, String> {
        let mut file =
            File::open(wal_path).map_err(|e| format!("failed to open WAL file: {e}"))?;
        let len = file
            .metadata()
            .map_err(|e| format!("failed to stat WAL file: {e}"))?
            .len();
        if len < 32 {
            return Ok(Vec::new());
        }
        let mut wal_hdr = [0u8; 32];
        file.read_exact(&mut wal_hdr)
            .map_err(|e| format!("failed to read WAL header: {e}"))?;
        let magic = u32::from_be_bytes([wal_hdr[0], wal_hdr[1], wal_hdr[2], wal_hdr[3]]);
        if magic != 0x377f_0682 && magic != 0x377f_0683 {
            return Err(format!("invalid WAL magic: 0x{magic:08x}"));
        }
        let page_size = u32::from_be_bytes([wal_hdr[8], wal_hdr[9], wal_hdr[10], wal_hdr[11]]);
        if page_size < 512 || !page_size.is_power_of_two() {
            return Err(format!("invalid WAL page size: {page_size}"));
        }
        let frame_stride = 24u64 + u64::from(page_size);
        let mut frames = Vec::new();
        let mut offset = 32u64;
        let mut idx = 0u32;
        while offset + frame_stride <= len && frames.len() < limit {
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("failed to seek WAL frame: {e}"))?;
            let mut fhdr = [0u8; 24];
            file.read_exact(&mut fhdr)
                .map_err(|e| format!("failed to read WAL frame header: {e}"))?;
            let page_number = u32::from_be_bytes([fhdr[0], fhdr[1], fhdr[2], fhdr[3]]);
            let db_size_after_commit = u32::from_be_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]);
            frames.push(WalFrameSummary {
                frame_index: idx,
                page_number,
                db_size_after_commit,
                is_commit: db_size_after_commit > 0,
                offset,
            });
            offset += frame_stride;
            idx += 1;
        }
        Ok(frames)
    }

    fn summarize_page(&self, page_number: u32, raw: &[u8]) -> PageSummary {
        let offset = u64::from(page_number.saturating_sub(1)) * u64::from(self.header.page_size);
        let hdr_off = if page_number == 1 { 100usize } else { 0usize };
        if raw.len() < hdr_off + 8 {
            return PageSummary {
                page_number,
                offset,
                len: raw.len() as u32,
                page_kind: "Truncated".to_string(),
                cell_count: None,
                freebytes: None,
                label: None,
            };
        }
        let page_type = raw[hdr_off];
        let (page_kind, is_btree) = match page_type {
            0x02 => ("InteriorIndexBTree", true),
            0x05 => ("InteriorTableBTree", true),
            0x0a => ("LeafIndexBTree", true),
            0x0d => ("LeafTableBTree", true),
            _ => {
                if page_number == self.header.freelist_trunk_page && page_number > 0 {
                    ("FreelistTrunk", false)
                } else {
                    ("OverflowOrFreelist", false)
                }
            }
        };

        let (cell_count, freebytes) = if is_btree {
            let cells = u16::from_be_bytes([raw[hdr_off + 3], raw[hdr_off + 4]]) as u32;
            let cell_content_start = {
                let v = u16::from_be_bytes([raw[hdr_off + 5], raw[hdr_off + 6]]);
                if v == 0 { 65536u32 } else { u32::from(v) }
            };
            let btree_hdr_len: u32 = if page_type == 0x02 || page_type == 0x05 { 12 } else { 8 };
            let ptr_array_end = (hdr_off as u32) + btree_hdr_len + cells * 2;
            let unalloc_gap = cell_content_start.saturating_sub(ptr_array_end);
            let frag = u32::from(raw[hdr_off + 7]);
            (Some(cells), Some(unalloc_gap + frag))
        } else {
            (None, None)
        };

        let label = if page_number == 1 {
            Some("sqlite_schema (Root + 100B File Header)".to_string())
        } else if page_number == self.header.freelist_trunk_page && page_number > 0 {
            Some(format!(
                "Freelist Trunk ({} free pages)",
                self.header.freelist_page_count
            ))
        } else {
            None
        };

        PageSummary {
            page_number,
            offset,
            len: raw.len() as u32,
            page_kind: page_kind.to_string(),
            cell_count,
            freebytes,
            label,
        }
    }
}

impl PageAccess for SqlitePageReader {
    fn page_size(&self) -> u32 {
        self.header.page_size
    }

    fn page_count(&self) -> u64 {
        self.header.page_count
    }

    fn list_pages(&self, start_page: u32, limit: u32) -> Result<Vec<PageSummary>, String> {
        let start = start_page.max(1);
        let max_page = self.header.page_count.min(u64::from(u32::MAX)) as u32;
        if start > max_page || limit == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(limit.saturating_sub(1)).min(max_page);
        let mut file = File::open(&self.path)
            .map_err(|e| format!("failed to open sqlite file for page listing: {e}"))?;
        let mut out = Vec::with_capacity((end - start + 1) as usize);
        let ps = self.header.page_size as usize;
        let mut buf = vec![0u8; ps];
        for page_no in start..=end {
            let offset = u64::from(page_no - 1) * u64::from(self.header.page_size);
            if offset >= self.file_len {
                break;
            }
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("seek failed for page {page_no}: {e}"))?;
            let to_read = (self.file_len - offset).min(ps as u64) as usize;
            file.read_exact(&mut buf[..to_read])
                .map_err(|e| format!("read failed for page {page_no}: {e}"))?;
            out.push(self.summarize_page(page_no, &buf[..to_read]));
        }
        Ok(out)
    }

    fn read_page(&self, page_number: u32) -> Result<PageData, String> {
        if page_number == 0 || u64::from(page_number) > self.header.page_count {
            return Err(format!(
                "page {page_number} out of range (1..={})",
                self.header.page_count
            ));
        }
        let offset = u64::from(page_number - 1) * u64::from(self.header.page_size);
        let to_read = self
            .file_len
            .saturating_sub(offset)
            .min(u64::from(self.header.page_size)) as usize;
        let mut file = File::open(&self.path)
            .map_err(|e| format!("failed to open sqlite file for page read: {e}"))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek failed for page {page_number}: {e}"))?;
        let mut raw_bytes = vec![0u8; to_read];
        file.read_exact(&mut raw_bytes)
            .map_err(|e| format!("read failed for page {page_number}: {e}"))?;
        let summary = self.summarize_page(page_number, &raw_bytes);
        Ok(PageData { summary, raw_bytes })
    }
}
