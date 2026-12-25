//! Chunked byte-level search over evidence byte streams.
//!
//! Supports encoded text search (with optional ASCII-range case folding),
//! hexadecimal byte patterns with `??` wildcards, and byte regular
//! expressions. Searches stream through the input in fixed-size chunks with
//! an overlap so cross-boundary matches are found exactly once.

use std::collections::HashSet;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use futileviewer_service::{ByteSearchHit, ByteSearchMode, ServiceError};
use memchr::memmem::Finder;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

/// Options controlling chunked scanning and hit limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchOptions {
    /// Number of new bytes read from the input per iteration.
    pub chunk_size: usize,
    /// Maximum number of hits returned across the whole search.
    pub max_hits: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            chunk_size: 4 * 1024 * 1024,
            max_hits: 10_000,
        }
    }
}

const DEFAULT_REGEX_MAX_LEN: usize = 4096;
const HARD_REGEX_MAX_LEN: usize = 16_384;
const PREVIEW_CONTEXT: usize = 16;
pub const MAX_TOTAL_PREVIEW_BYTES: usize = 4 * 1024 * 1024;

/// Structured outcome returned by progress-aware byte searches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchOutcome {
    pub hits: Vec<ByteSearchHit>,
    pub truncated: bool,
    pub truncated_reason: Option<String>,
    pub scanned_bytes: u64,
    pub total_bytes: u64,
}

/// Optional atomic progress counters updated during chunked scanning.
#[derive(Default)]
pub struct SearchProgressCounters<'a> {
    pub scanned_bytes: Option<&'a AtomicU64>,
    pub hit_count: Option<&'a AtomicUsize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncKind {
    Utf8,
    Ascii,
    Utf16Le,
    Utf16Be,
    Latin1,
    Gb18030,
    Big5,
    ShiftJis,
}

impl EncKind {
    fn parse(name: &str) -> Option<(String, Self)> {
        let normalized = name.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "utf-8" | "utf8" => Some(("utf-8".to_string(), Self::Utf8)),
            "ascii" | "us-ascii" => Some(("ascii".to_string(), Self::Ascii)),
            "utf-16le" | "utf16le" => Some(("utf-16le".to_string(), Self::Utf16Le)),
            "utf-16be" | "utf16be" => Some(("utf-16be".to_string(), Self::Utf16Be)),
            "latin-1" | "latin1" | "iso-8859-1" => Some(("latin-1".to_string(), Self::Latin1)),
            "gb18030" | "gbk" | "gb2312" => Some(("gb18030".to_string(), Self::Gb18030)),
            "big5" => Some(("big5".to_string(), Self::Big5)),
            "shift-jis" | "shift_jis" | "sjis" => Some(("shift-jis".to_string(), Self::ShiftJis)),
            _ => None,
        }
    }

    fn encode_pattern(self, pattern: &str) -> Result<Vec<u8>, ServiceError> {
        match self {
            Self::Utf8 => Ok(pattern.as_bytes().to_vec()),
            Self::Ascii => {
                if !pattern.is_ascii() {
                    return Err(ServiceError::InvalidArgument(
                        "ascii encoding requires an ASCII-only pattern".to_string(),
                    ));
                }
                Ok(pattern.as_bytes().to_vec())
            }
            Self::Latin1 => {
                let mut out = Vec::with_capacity(pattern.len());
                for ch in pattern.chars() {
                    let code = ch as u32;
                    if code > 0xFF {
                        return Err(ServiceError::InvalidArgument(format!(
                            "latin-1 encoding cannot represent character U+{code:04X}"
                        )));
                    }
                    out.push(code as u8);
                }
                Ok(out)
            }
            Self::Utf16Le => {
                let mut out = Vec::with_capacity(pattern.len() * 2);
                for unit in pattern.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                Ok(out)
            }
            Self::Utf16Be => {
                let mut out = Vec::with_capacity(pattern.len() * 2);
                for unit in pattern.encode_utf16() {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
                Ok(out)
            }
            Self::Gb18030 => {
                let (encoded, _, had_errors) = encoding_rs::GB18030.encode(pattern);
                if had_errors {
                    return Err(ServiceError::InvalidArgument(
                        "gb18030 encoding cannot represent one or more characters".to_string(),
                    ));
                }
                Ok(encoded.into_owned())
            }
            Self::Big5 => {
                let (encoded, _, had_errors) = encoding_rs::BIG5.encode(pattern);
                if had_errors {
                    return Err(ServiceError::InvalidArgument(
                        "big5 encoding cannot represent one or more characters".to_string(),
                    ));
                }
                Ok(encoded.into_owned())
            }
            Self::ShiftJis => {
                let (encoded, _, had_errors) = encoding_rs::SHIFT_JIS.encode(pattern);
                if had_errors {
                    return Err(ServiceError::InvalidArgument(
                        "shift-jis encoding cannot represent one or more characters".to_string(),
                    ));
                }
                Ok(encoded.into_owned())
            }
        }
    }
}

/// Fold ASCII letters to lowercase while preserving the encoding's code-unit
/// layout. Non-ASCII bytes are left untouched.
fn fold_ascii(input: &[u8], kind: EncKind) -> Vec<u8> {
    match kind {
        EncKind::Utf8 | EncKind::Ascii | EncKind::Latin1 => input
            .iter()
            .map(|&b| if b.is_ascii_uppercase() { b + 32 } else { b })
            .collect(),
        // Multi-byte CJK encodings can contain 0x41..=0x5A as trail bytes, so
        // leave bytes untouched during ASCII case folding.
        EncKind::Gb18030 | EncKind::Big5 | EncKind::ShiftJis => input.to_vec(),
        EncKind::Utf16Le => {
            let mut out = input.to_vec();
            if out.len() < 2 {
                return out;
            }
            // Fold ASCII-range code units strictly on 2-byte code unit boundaries.
            for i in (0..out.len() - 1).step_by(2) {
                if (0x41..=0x5A).contains(&out[i]) && out[i + 1] == 0x00 {
                    out[i] += 0x20;
                }
            }
            out
        }
        EncKind::Utf16Be => {
            let mut out = input.to_vec();
            if out.len() < 2 {
                return out;
            }
            // Fold ASCII-range code units strictly on 2-byte code unit boundaries.
            for i in (0..out.len() - 1).step_by(2) {
                if out[i] == 0x00 && (0x41..=0x5A).contains(&out[i + 1]) {
                    out[i + 1] += 0x20;
                }
            }
            out
        }
    }
}

#[derive(Debug, Clone)]
struct TextNeedle {
    encoding: Arc<str>,
    kind: EncKind,
    needle: Vec<u8>,
    finder: Finder<'static>,
    fold: bool,
}

#[derive(Debug, Clone)]
enum CompiledMode {
    Text {
        needles: Vec<TextNeedle>,
        overlap: usize,
    },
    Hex {
        pattern: Vec<Option<u8>>,
        overlap: usize,
    },
    Regex {
        regex: Regex,
        max_match_len: usize,
        overlap: usize,
    },
}

impl CompiledMode {
    fn compile(mode: &ByteSearchMode) -> Result<Self, ServiceError> {
        match mode {
            ByteSearchMode::Text {
                pattern,
                encodings,
                ascii_case_insensitive,
            } => {
                if pattern.is_empty() {
                    return Err(ServiceError::InvalidArgument(
                        "text search pattern must not be empty".to_string(),
                    ));
                }
                let requested: Vec<String> = if encodings.is_empty() {
                    vec!["utf-8".to_string()]
                } else {
                    encodings.clone()
                };
                let mut needles = Vec::with_capacity(requested.len());
                let mut max_len = 0usize;
                for name in &requested {
                    let (canonical, kind) = EncKind::parse(name).ok_or_else(|| {
                        ServiceError::InvalidArgument(format!("unsupported text encoding: {name}"))
                    })?;
                    let encoded = kind.encode_pattern(pattern)?;
                    let needle = if *ascii_case_insensitive {
                        fold_ascii(&encoded, kind)
                    } else {
                        encoded
                    };
                    max_len = max_len.max(needle.len());
                    let finder = Finder::new(&needle).into_owned();
                    needles.push(TextNeedle {
                        encoding: Arc::from(canonical),
                        kind,
                        needle,
                        finder,
                        fold: *ascii_case_insensitive,
                    });
                }
                Ok(Self::Text {
                    needles,
                    overlap: max_len.saturating_sub(1),
                })
            }
            ByteSearchMode::HexPattern { pattern } => {
                let parsed = parse_hex_pattern(pattern)?;
                let overlap = parsed.len().saturating_sub(1);
                Ok(Self::Hex {
                    pattern: parsed,
                    overlap,
                })
            }
            ByteSearchMode::ByteRegex {
                pattern,
                max_match_len,
            } => {
                if pattern.is_empty() {
                    return Err(ServiceError::InvalidArgument(
                        "byte regex pattern must not be empty".to_string(),
                    ));
                }
                let limit = if *max_match_len == 0 {
                    DEFAULT_REGEX_MAX_LEN
                } else {
                    (*max_match_len).min(HARD_REGEX_MAX_LEN)
                };
                let regex = regex::bytes::RegexBuilder::new(pattern)
                    .size_limit(64 * 1024 * 1024)
                    .build()
                    .map_err(|err| {
                        ServiceError::InvalidArgument(format!("invalid byte regex: {err}"))
                    })?;
                Ok(Self::Regex {
                    regex,
                    max_match_len: limit,
                    overlap: limit.saturating_sub(1),
                })
            }
        }
    }

    fn overlap(&self) -> usize {
        match self {
            Self::Text { overlap, .. } => *overlap,
            Self::Hex { overlap, .. } => *overlap,
            Self::Regex { overlap, .. } => *overlap,
        }
    }
}

fn parse_hex_pattern(pattern: &str) -> Result<Vec<Option<u8>>, ServiceError> {
    let compact: Vec<char> = pattern.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(ServiceError::InvalidArgument(
            "hex pattern must not be empty".to_string(),
        ));
    }
    if !compact.len().is_multiple_of(2) {
        return Err(ServiceError::InvalidArgument(
            "hex pattern must contain an even number of digits".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    for pair in compact.chunks(2) {
        let token: String = pair.iter().collect();
        if token == "??" {
            out.push(None);
        } else if token.contains('?') {
            return Err(ServiceError::InvalidArgument(format!(
                "invalid hex wildcard token: {token}"
            )));
        } else {
            let byte = u8::from_str_radix(&token, 16)
                .map_err(|_| ServiceError::InvalidArgument(format!("invalid hex byte: {token}")))?;
            out.push(Some(byte));
        }
    }
    Ok(out)
}

fn preview_hex(window: &[u8], start: usize, len: usize) -> String {
    let end = start.saturating_add(len).min(window.len());
    let from = start.saturating_sub(PREVIEW_CONTEXT);
    let to = end.saturating_add(PREVIEW_CONTEXT).min(window.len());
    let mut out = String::with_capacity((to - from) * 2);
    for byte in &window[from..to] {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn matches_wildcard(window: &[u8], start: usize, pattern: &[Option<u8>]) -> bool {
    pattern
        .iter()
        .enumerate()
        .all(|(idx, expected)| match expected {
            Some(byte) => window[start + idx] == *byte,
            None => true,
        })
}

type HitKey = (u64, Option<Arc<str>>);
type WindowHit = (u64, usize, Option<Arc<str>>);

struct WindowHitCollector<'a> {
    hits: Vec<WindowHit>,
    existing_seen: &'a HashSet<HitKey>,
    window_seen: HashSet<HitKey>,
    max_hits: usize,
    truncated: bool,
}

impl<'a> WindowHitCollector<'a> {
    fn new(existing_seen: &'a HashSet<HitKey>, max_hits: usize) -> Self {
        Self {
            hits: Vec::new(),
            existing_seen,
            window_seen: HashSet::new(),
            max_hits,
            truncated: false,
        }
    }

    /// Record a candidate hit; returns `false` once the remaining hit budget is
    /// exhausted and another distinct hit proves the result is truncated.
    fn push(&mut self, offset: u64, len: usize, encoding: Option<Arc<str>>) -> bool {
        if self.truncated {
            return false;
        }
        let key = (offset, encoding.clone());
        if self.existing_seen.contains(&key) {
            return true;
        }
        if !self.window_seen.insert(key) {
            return true;
        }
        if self.hits.len() >= self.max_hits {
            self.truncated = true;
            return false;
        }
        self.hits.push((offset, len, encoding));
        true
    }
}

fn search_window(
    compiled: &CompiledMode,
    window: &[u8],
    window_start: u64,
    max_hits: usize,
    existing_seen: &HashSet<HitKey>,
) -> Result<(Vec<WindowHit>, bool), ServiceError> {
    let mut collector = WindowHitCollector::new(existing_seen, max_hits);
    match compiled {
        CompiledMode::Text { needles, .. } => {
            'needles: for needle in needles {
                let needle_len = needle.needle.len();
                if needle.fold {
                    if matches!(needle.kind, EncKind::Utf16Le | EncKind::Utf16Be) {
                        for phase in 0..=1usize {
                            if window.len() <= phase {
                                continue;
                            }
                            let folded_slice = fold_ascii(&window[phase..], needle.kind);
                            for rel in needle.finder.find_iter(&folded_slice) {
                                if rel % 2 == 0
                                    && !collector.push(
                                        window_start + (phase + rel) as u64,
                                        needle_len,
                                        Some(needle.encoding.clone()),
                                    )
                                {
                                    break 'needles;
                                }
                            }
                            if collector.truncated {
                                break 'needles;
                            }
                        }
                    } else {
                        let folded_window = fold_ascii(window, needle.kind);
                        for start in needle.finder.find_iter(&folded_window) {
                            if !collector.push(
                                window_start + start as u64,
                                needle_len,
                                Some(needle.encoding.clone()),
                            ) {
                                break 'needles;
                            }
                        }
                    }
                } else {
                    for start in needle.finder.find_iter(window) {
                        if !collector.push(
                            window_start + start as u64,
                            needle_len,
                            Some(needle.encoding.clone()),
                        ) {
                            break 'needles;
                        }
                    }
                }
            }
        }
        CompiledMode::Hex { pattern, .. } => {
            let plen = pattern.len();
            if plen == 0 || window.len() < plen {
                return Ok((Vec::new(), false));
            }
            let candidate_count = window.len() - plen + 1;
            if let Some((anchor_idx, anchor_byte)) = pattern
                .iter()
                .enumerate()
                .find_map(|(idx, byte)| byte.map(|b| (idx, b)))
            {
                let mut next_start = 0usize;
                while next_start < candidate_count {
                    if collector.truncated {
                        break;
                    }
                    let search_from = next_start + anchor_idx;
                    let search_to = candidate_count - 1 + anchor_idx + 1;
                    if search_from >= search_to || search_to > window.len() {
                        break;
                    }
                    let Some(rel) = memchr::memchr(anchor_byte, &window[search_from..search_to])
                    else {
                        break;
                    };
                    let candidate = next_start + rel;
                    if candidate < candidate_count
                        && matches_wildcard(window, candidate, pattern)
                        && !collector.push(window_start + candidate as u64, plen, None)
                    {
                        break;
                    }
                    next_start = candidate + 1;
                }
            } else {
                for candidate in 0..candidate_count {
                    if !collector.push(window_start + candidate as u64, plen, None) {
                        break;
                    }
                }
            }
        }
        CompiledMode::Regex {
            regex,
            max_match_len,
            ..
        } => {
            for matched in regex.find_iter(window) {
                if matched.len() > *max_match_len {
                    return Err(ServiceError::InvalidArgument(format!(
                        "regex match of length {} exceeds max_match_len {}",
                        matched.len(),
                        max_match_len
                    )));
                }
                if !collector.push(window_start + matched.start() as u64, matched.len(), None) {
                    break;
                }
            }
        }
    }
    let truncated = collector.truncated;
    let mut found = collector.hits;
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    Ok((found, truncated))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn ensure_options(options: &SearchOptions) -> Result<(), ServiceError> {
    if options.chunk_size == 0 {
        return Err(ServiceError::InvalidArgument(
            "chunk_size must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

fn search_compiled<R: Read + Seek>(
    reader: &mut R,
    total_size: u64,
    compiled: &CompiledMode,
    options: &SearchOptions,
    cancel: Option<&AtomicBool>,
    counters: Option<&SearchProgressCounters<'_>>,
    max_total_preview_bytes: usize,
) -> Result<SearchOutcome, ServiceError> {
    ensure_options(options)?;
    reader.seek(SeekFrom::Start(0))?;

    let overlap = compiled.overlap();
    let mut tail: Vec<u8> = Vec::new();
    let mut hits: Vec<ByteSearchHit> = Vec::new();
    let mut seen: HashSet<HitKey> = HashSet::new();
    let mut buffer = vec![0u8; options.chunk_size];
    let mut read_pos = 0u64;

    let mut total_preview_bytes = 0usize;

    while read_pos < total_size {
        if is_cancelled(cancel) {
            return Err(ServiceError::Cancelled("byte search cancelled".to_string()));
        }
        let to_read = (total_size - read_pos).min(options.chunk_size as u64) as usize;
        let mut filled = 0usize;
        while filled < to_read {
            match reader.read(&mut buffer[filled..to_read]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        if filled == 0 {
            break;
        }

        let mut window = Vec::with_capacity(tail.len() + filled);
        window.extend_from_slice(&tail);
        window.extend_from_slice(&buffer[..filled]);
        let window_start = read_pos - tail.len() as u64;

        let remaining_budget = options.max_hits.saturating_sub(hits.len());
        let (found, window_truncated) =
            search_window(compiled, &window, window_start, remaining_budget, &seen)?;
        for (offset, len, encoding) in found {
            seen.insert((offset, encoding.clone()));
            let local_start = (offset - window_start) as usize;
            let preview = preview_hex(&window, local_start, len);
            if total_preview_bytes.saturating_add(preview.len()) > max_total_preview_bytes
                && !hits.is_empty()
            {
                let scanned = read_pos.saturating_add(filled as u64).min(total_size);
                if let Some(c) = counters {
                    if let Some(sb) = c.scanned_bytes {
                        sb.store(scanned, Ordering::Relaxed);
                    }
                    if let Some(hc) = c.hit_count {
                        hc.store(hits.len(), Ordering::Relaxed);
                    }
                }
                return Ok(SearchOutcome {
                    hits,
                    truncated: true,
                    truncated_reason: Some("preview_budget".to_string()),
                    scanned_bytes: scanned,
                    total_bytes: total_size,
                });
            }
            total_preview_bytes = total_preview_bytes.saturating_add(preview.len());
            hits.push(ByteSearchHit {
                offset,
                len,
                encoding: encoding.map(|value| value.to_string()),
                preview_hex: preview,
                region: None,
                wal_frame: None,
                page_number: None,
                table_name: None,
            });
            if let Some(c) = counters {
                if let Some(hc) = c.hit_count {
                    hc.store(hits.len(), Ordering::Relaxed);
                }
            }
        }
        if window_truncated {
            let scanned = read_pos.saturating_add(filled as u64).min(total_size);
            if let Some(c) = counters {
                if let Some(sb) = c.scanned_bytes {
                    sb.store(scanned, Ordering::Relaxed);
                }
                if let Some(hc) = c.hit_count {
                    hc.store(hits.len(), Ordering::Relaxed);
                }
            }
            return Ok(SearchOutcome {
                hits,
                truncated: true,
                truncated_reason: Some("max_hits".to_string()),
                scanned_bytes: scanned,
                total_bytes: total_size,
            });
        }

        let keep = overlap.min(window.len());
        if keep == 0 {
            tail.clear();
        } else {
            tail = window[window.len() - keep..].to_vec();
        }
        read_pos += filled as u64;
        if let Some(c) = counters {
            if let Some(sb) = c.scanned_bytes {
                sb.store(read_pos, Ordering::Relaxed);
            }
        }
    }

    Ok(SearchOutcome {
        hits,
        truncated: false,
        truncated_reason: None,
        scanned_bytes: read_pos,
        total_bytes: total_size,
    })
}

/// Search a seekable reader of `total_size` bytes using chunked overlap
/// scanning, returning full truncation metadata and updating live counters.
pub fn search_reader_with_progress<R: Read + Seek>(
    reader: &mut R,
    total_size: u64,
    mode: &ByteSearchMode,
    options: &SearchOptions,
    cancel: Option<&AtomicBool>,
    counters: Option<&SearchProgressCounters<'_>>,
) -> Result<SearchOutcome, ServiceError> {
    let compiled = CompiledMode::compile(mode)?;
    search_compiled(
        reader,
        total_size,
        &compiled,
        options,
        cancel,
        counters,
        MAX_TOTAL_PREVIEW_BYTES,
    )
}

/// Convenience wrapper that searches an in-memory byte slice with progress and truncation metadata.
pub fn search_bytes_with_progress(
    data: &[u8],
    mode: &ByteSearchMode,
    options: &SearchOptions,
    cancel: Option<&AtomicBool>,
    counters: Option<&SearchProgressCounters<'_>>,
) -> Result<SearchOutcome, ServiceError> {
    let mut cursor = Cursor::new(data);
    search_reader_with_progress(
        &mut cursor,
        data.len() as u64,
        mode,
        options,
        cancel,
        counters,
    )
}

/// Search a seekable reader of `total_size` bytes using chunked overlap
/// scanning.
pub fn search_reader<R: Read + Seek>(
    reader: &mut R,
    total_size: u64,
    mode: &ByteSearchMode,
    options: &SearchOptions,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<ByteSearchHit>, ServiceError> {
    search_reader_with_progress(reader, total_size, mode, options, cancel, None)
        .map(|outcome| outcome.hits)
}

/// Convenience wrapper that searches an in-memory byte slice.
pub fn search_bytes(
    data: &[u8],
    mode: &ByteSearchMode,
    options: &SearchOptions,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<ByteSearchHit>, ServiceError> {
    let mut cursor = Cursor::new(data);
    search_reader(&mut cursor, data.len() as u64, mode, options, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(chunk_size: usize, max_hits: usize) -> SearchOptions {
        SearchOptions {
            chunk_size,
            max_hits,
        }
    }

    #[test]
    fn text_multi_encoding_and_ascii_case_folding() {
        let mut data = Vec::new();
        data.extend_from_slice(b"xxAbxx");
        let le: Vec<u8> = "aB".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let be: Vec<u8> = "AB".encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
        data.extend_from_slice(&le);
        data.push(0xFF);
        data.extend_from_slice(&be);

        let mode = ByteSearchMode::Text {
            pattern: "ab".to_string(),
            encodings: vec![
                "utf-8".to_string(),
                "utf-16le".to_string(),
                "utf-16be".to_string(),
            ],
            ascii_case_insensitive: true,
        };
        let hits = search_bytes(&data, &mode, &SearchOptions::default(), None).unwrap();
        assert_eq!(hits.len(), 3);
        let encs: Vec<&str> = hits
            .iter()
            .map(|h| h.encoding.as_deref().unwrap())
            .collect();
        assert!(encs.contains(&"utf-8"));
        assert!(encs.contains(&"utf-16le"));
        assert!(encs.contains(&"utf-16be"));
        assert_eq!(hits[0].offset, 2);
        assert_eq!(hits[0].len, 2);

        // Default encoding is UTF-8, and matching is case-sensitive by default.
        let sensitive = ByteSearchMode::Text {
            pattern: "Ab".to_string(),
            encodings: vec![],
            ascii_case_insensitive: false,
        };
        let hits = search_bytes(b"xxAbxxab", &sensitive, &SearchOptions::default(), None).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 2);
        assert_eq!(hits[0].encoding.as_deref(), Some("utf-8"));
    }

    #[test]
    fn latin1_encoding_finds_non_ascii_text() {
        let data = [0x00, b'c', b'a', b'f', 0xE9, 0x00];
        let mode = ByteSearchMode::Text {
            pattern: "café".to_string(),
            encodings: vec!["latin-1".to_string()],
            ascii_case_insensitive: false,
        };
        let hits = search_bytes(&data, &mode, &SearchOptions::default(), None).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 1);
        assert_eq!(hits[0].len, 4);
        assert_eq!(hits[0].encoding.as_deref(), Some("latin-1"));
    }

    #[test]
    fn hex_wildcard_pattern() {
        let data = b"xxSQLite format 3\0yy";
        for (pattern, expected_len) in [("53 51 ?? 69 74 65", 6), ("5351??69", 4)] {
            let mode = ByteSearchMode::HexPattern {
                pattern: pattern.to_string(),
            };
            let hits = search_bytes(data, &mode, &SearchOptions::default(), None).unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].offset, 2);
            assert_eq!(hits[0].len, expected_len);
            assert_eq!(hits[0].encoding, None);
        }
    }

    #[test]
    fn byte_regex_and_max_match_len() {
        let mode = ByteSearchMode::ByteRegex {
            pattern: "[0-9]+".to_string(),
            max_match_len: 16,
        };
        let hits = search_bytes(b"abc-12345-xyz", &mode, &SearchOptions::default(), None).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 4);
        assert_eq!(hits[0].len, 5);
        assert_eq!(hits[0].encoding, None);

        let too_long = ByteSearchMode::ByteRegex {
            pattern: "a+".to_string(),
            max_match_len: 4,
        };
        let data = vec![b'a'; 16];
        let err = search_bytes(&data, &too_long, &SearchOptions::default(), None).unwrap_err();
        assert!(matches!(err, ServiceError::InvalidArgument(_)));
    }

    #[test]
    fn cross_chunk_boundary_is_found_once() {
        let mut data = vec![b'.'; 40];
        data[14..20].copy_from_slice(b"NEEDLE");
        let mode = ByteSearchMode::Text {
            pattern: "NEEDLE".to_string(),
            encodings: vec!["utf-8".to_string()],
            ascii_case_insensitive: false,
        };
        let options = opts(16, 100);
        let mut cursor = Cursor::new(&data);
        let hits = search_reader(&mut cursor, data.len() as u64, &mode, &options, None).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 14);
        assert_eq!(hits[0].len, 6);
    }

    #[test]
    fn invalid_hex_is_rejected() {
        for pattern in ["5", "zz", "5g", "?? ?", ""] {
            let mode = ByteSearchMode::HexPattern {
                pattern: pattern.to_string(),
            };
            let err = search_bytes(b"data", &mode, &SearchOptions::default(), None).unwrap_err();
            assert!(matches!(err, ServiceError::InvalidArgument(_)));
        }
    }

    #[test]
    fn cancellation_returns_cancelled() {
        let cancel = AtomicBool::new(true);
        let mode = ByteSearchMode::Text {
            pattern: "abc".to_string(),
            encodings: vec![],
            ascii_case_insensitive: false,
        };
        let err = search_bytes(
            b"some abc bytes",
            &mode,
            &SearchOptions::default(),
            Some(&cancel),
        )
        .unwrap_err();
        assert!(matches!(err, ServiceError::Cancelled(_)));
    }

    #[test]
    fn utf16_case_folding_respects_two_byte_code_unit_alignment() {
        // UTF-16LE bytes for U+4100 (0x00, 0x41) followed by U+0000 (0x00, 0x00):
        // At odd offset 1..3, bytes are [0x41, 0x00], which must NOT be folded to [0x61, 0x00].
        let non_ascii = [0x00u8, 0x41, 0x00, 0x00];
        let folded = fold_ascii(&non_ascii, EncKind::Utf16Le);
        assert_eq!(
            folded, non_ascii,
            "UTF-16LE case folding must not corrupt odd-aligned non-ASCII code units"
        );
    }

    #[test]
    fn v2_02_reports_preview_budget_truncation_and_progress() {
        let data = b"AAABBBAAABBBAAABBBAAABBBAAABBB";
        let mode = ByteSearchMode::Text {
            pattern: "AAA".to_string(),
            encodings: vec!["utf-8".to_string()],
            ascii_case_insensitive: false,
        };
        let compiled = CompiledMode::compile(&mode).unwrap();
        let scanned = AtomicU64::new(0);
        let hit_count = AtomicUsize::new(0);
        let counters = SearchProgressCounters {
            scanned_bytes: Some(&scanned),
            hit_count: Some(&hit_count),
        };
        let mut cursor = Cursor::new(data.as_slice());
        // Preview budget smaller than 2 hits, while max_hits is 100.
        let outcome = search_compiled(
            &mut cursor,
            data.len() as u64,
            &compiled,
            &opts(16, 100),
            None,
            Some(&counters),
            64,
        )
        .unwrap();
        assert!(
            outcome.truncated,
            "preview budget should mark truncated=true"
        );
        assert_eq!(outcome.truncated_reason.as_deref(), Some("preview_budget"));
        assert!(outcome.hits.len() < 100);
        assert_eq!(hit_count.load(Ordering::Relaxed), outcome.hits.len());
        assert!(scanned.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn search_window_respects_max_hits_budget_and_marks_truncated() {
        let data = b"AAA AAA AAA AAA";
        let mode = ByteSearchMode::Text {
            pattern: "AAA".to_string(),
            encodings: vec!["utf-8".to_string()],
            ascii_case_insensitive: false,
        };

        // 4 actual hits with budget 2 must stop early and report max_hits truncation.
        let outcome = search_bytes_with_progress(data, &mode, &opts(1024, 2), None, None).unwrap();
        assert_eq!(outcome.hits.len(), 2);
        assert!(outcome.truncated);
        assert_eq!(outcome.truncated_reason.as_deref(), Some("max_hits"));

        // Exactly max_hits matches must not be marked truncated.
        let outcome = search_bytes_with_progress(data, &mode, &opts(1024, 4), None, None).unwrap();
        assert_eq!(outcome.hits.len(), 4);
        assert!(!outcome.truncated);
        assert_eq!(outcome.truncated_reason, None);

        // A single dense 4 MiB-style window must not materialize millions of hits.
        let dense = vec![b'A'; 256 * 1024];
        let single = ByteSearchMode::Text {
            pattern: "A".to_string(),
            encodings: vec!["utf-8".to_string()],
            ascii_case_insensitive: false,
        };
        let outcome =
            search_bytes_with_progress(&dense, &single, &opts(1024 * 1024, 5), None, None).unwrap();
        assert_eq!(outcome.hits.len(), 5);
        assert!(outcome.truncated);
        assert_eq!(outcome.truncated_reason.as_deref(), Some("max_hits"));
        let offsets: Vec<u64> = outcome.hits.iter().map(|hit| hit.offset).collect();
        assert_eq!(offsets, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn v2_02_progress_reaches_total_bytes_on_complete_scan() {
        let data = vec![b'x'; 100];
        let mode = ByteSearchMode::Text {
            pattern: "zzz".to_string(),
            encodings: vec!["utf-8".to_string()],
            ascii_case_insensitive: false,
        };
        let scanned = AtomicU64::new(0);
        let hit_count = AtomicUsize::new(0);
        let counters = SearchProgressCounters {
            scanned_bytes: Some(&scanned),
            hit_count: Some(&hit_count),
        };
        let outcome =
            search_bytes_with_progress(&data, &mode, &opts(32, 100), None, Some(&counters))
                .unwrap();
        assert!(!outcome.truncated);
        assert_eq!(outcome.truncated_reason, None);
        assert_eq!(outcome.scanned_bytes, 100);
        assert_eq!(outcome.total_bytes, 100);
        assert_eq!(scanned.load(Ordering::Relaxed), 100);
    }
}
