//! Streaming read-only file access backed by `memmap2::Mmap` with automatic
//! fallback to paged `File` seek/read for empty files, unsupported filesystems,
//! or externally mutated files.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use memmap2::Mmap;

enum Backing {
    Mmap(Mmap),
    File(Mutex<File>),
    Empty,
}

/// Safe read-only random-access view over a potentially multi-GB evidence file.
pub struct ReadOnlyFileView {
    path: PathBuf,
    len: u64,
    backing: Backing,
}

impl ReadOnlyFileView {
    /// Open a file read-only. Uses `memmap2::Mmap` when safe and non-empty,
    /// falling back transparently to a read-only `File` handle if mmap fails.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path)?;
        let len = file.metadata()?.len();
        if len == 0 {
            return Ok(Self {
                path,
                len: 0,
                backing: Backing::Empty,
            });
        }
        // SAFETY: We only ever map read-only (`Mmap::map`), record the initial
        // length, and guard bounds before every slice access. If mapping fails
        // (e.g., network share or virtual FS), we fall back to `File` reads.
        let backing = match unsafe { Mmap::map(&file) } {
            Ok(mmap) if mmap.len() as u64 == len => Backing::Mmap(mmap),
            _ => Backing::File(Mutex::new(file)),
        };
        Ok(Self { path, len, backing })
    }

    /// Total length of the file in bytes at open time.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_mmap(&self) -> bool {
        matches!(self.backing, Backing::Mmap(_))
    }

    /// Read up to `len` bytes starting at `offset`. Returns an empty `Vec` if
    /// `offset >= self.len()`.
    pub fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if len == 0 || offset >= self.len {
            return Ok(Vec::new());
        }
        let available = (self.len - offset).min(len as u64) as usize;
        match &self.backing {
            Backing::Empty => Ok(Vec::new()),
            Backing::Mmap(mmap) => {
                // Guard against external truncation before slicing.
                if let Ok(meta) = std::fs::metadata(&self.path) {
                    if meta.len() < offset.saturating_add(available as u64) {
                        return self.read_fallback(offset, available);
                    }
                }
                let start = offset as usize;
                let end = start.saturating_add(available).min(mmap.len());
                Ok(mmap[start..end].to_vec())
            }
            Backing::File(mutex) => {
                let mut file = mutex
                    .lock()
                    .map_err(|_| io::Error::other("read-only file lock poisoned"))?;
                file.seek(SeekFrom::Start(offset))?;
                let mut buf = vec![0u8; available];
                let n = file.read(&mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
        }
    }

    fn read_fallback(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        let n = file.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn reads_chunks_from_readonly_view() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"0123456789abcdef").unwrap();
        tmp.flush().unwrap();

        let view = ReadOnlyFileView::open(tmp.path()).unwrap();
        assert_eq!(view.len(), 16);
        assert_eq!(view.read_at(4, 6).unwrap(), b"456789");
        assert_eq!(view.read_at(14, 10).unwrap(), b"ef");
        assert!(view.read_at(32, 4).unwrap().is_empty());
    }
}
