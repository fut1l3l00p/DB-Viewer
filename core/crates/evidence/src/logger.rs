//! Thread-safe append-only JSONL session logger with lightweight SHA-256 hash chaining.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{SecondsFormat, Utc};
use futileviewer_service::{ServiceError, SessionEvent, SourceId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Integrity verification summary for `sessions.jsonl` hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainReport {
    pub path: String,
    pub total_entries: usize,
    pub verified_entries: usize,
    pub legacy_entries: usize,
    pub valid: bool,
    pub first_broken_line: Option<usize>,
    pub head_sha256: Option<String>,
}

fn compute_entry_hash(event: &SessionEvent, prev_sha256: &str) -> Result<String, ServiceError> {
    let mut canonical = event.clone();
    canonical.prev_sha256 = Some(prev_sha256.to_string());
    canonical.entry_sha256 = None;
    let payload = serde_json::to_string(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(prev_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(payload.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

#[derive(Debug, Clone)]
pub struct SessionLogger {
    path: PathBuf,
    lock: Arc<Mutex<Option<String>>>,
}

impl SessionLogger {
    pub fn new(sidecar_root: impl AsRef<Path>) -> Self {
        Self {
            path: sidecar_root.as_ref().join("sessions.jsonl"),
            lock: Arc::new(Mutex::new(None)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_last_hash_unlocked(&self) -> String {
        let Ok(file) = fs::File::open(&self.path) else {
            return GENESIS_HASH.to_string();
        };
        let reader = BufReader::new(file);
        let mut last_hash = GENESIS_HASH.to_string();
        for line in reader.lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<SessionEvent>(&line) {
                if let Some(h) = ev.entry_sha256 {
                    last_hash = h;
                }
            }
        }
        last_hash
    }

    pub fn log(
        &self,
        source_id: Option<SourceId>,
        kind: &str,
        meta: BTreeMap<String, String>,
    ) -> Result<SessionEvent, ServiceError> {
        let mut guard = self
            .lock
            .lock()
            .map_err(|_| ServiceError::Internal("session log lock poisoned".to_string()))?;

        let prev = match &*guard {
            Some(cached) => cached.clone(),
            None => self.read_last_hash_unlocked(),
        };

        let mut event = SessionEvent {
            ts_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            source_id,
            kind: kind.to_string(),
            meta,
            prev_sha256: Some(prev.clone()),
            entry_sha256: None,
        };
        let entry_hash = compute_entry_hash(&event, &prev)?;
        event.entry_sha256 = Some(entry_hash.clone());
        let line = serde_json::to_string(&event)?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                ServiceError::Io(format!(
                    "failed to create session log directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| {
                ServiceError::Io(format!(
                    "failed to open session log {}: {error}",
                    self.path.display()
                ))
            })?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;
        *guard = Some(entry_hash);
        Ok(event)
    }

    pub fn read_events(
        &self,
        source_id: Option<&SourceId>,
    ) -> Result<Vec<SessionEvent>, ServiceError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ServiceError::Internal("session log lock poisoned".to_string()))?;
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.path).map_err(|error| {
            ServiceError::Io(format!(
                "failed to open session log {}: {error}",
                self.path.display()
            ))
        })?;
        let reader = BufReader::new(file);
        let mut events = Vec::new();
        for (index, line_result) in reader.lines().enumerate() {
            let line = line_result.map_err(|error| {
                ServiceError::Io(format!(
                    "failed to read session log line {}: {error}",
                    index + 1
                ))
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let event: SessionEvent = serde_json::from_str(&line).map_err(|error| {
                ServiceError::Serialization(format!(
                    "invalid session log entry on line {}: {error}",
                    index + 1
                ))
            })?;
            events.push(event);
        }
        if let Some(filter) = source_id {
            events.retain(|event| event.source_id.as_ref() == Some(filter));
        }
        Ok(events)
    }

    /// Verify the SHA-256 hash chain across all entries in `sessions.jsonl`.
    pub fn verify_chain(&self) -> Result<AuditChainReport, ServiceError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ServiceError::Internal("session log lock poisoned".to_string()))?;
        let path_str = self.path.to_string_lossy().into_owned();
        if !self.path.exists() {
            return Ok(AuditChainReport {
                path: path_str,
                total_entries: 0,
                verified_entries: 0,
                legacy_entries: 0,
                valid: true,
                first_broken_line: None,
                head_sha256: None,
            });
        }
        let file = fs::File::open(&self.path).map_err(|error| {
            ServiceError::Io(format!(
                "failed to open session log {}: {error}",
                self.path.display()
            ))
        })?;
        let reader = BufReader::new(file);
        let mut total_entries = 0usize;
        let mut verified_entries = 0usize;
        let mut legacy_entries = 0usize;
        let mut seen_hashed = false;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut first_broken_line: Option<usize> = None;
        let mut head_sha256: Option<String> = None;

        for (idx, line_result) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let line = line_result.map_err(|error| {
                ServiceError::Io(format!(
                    "failed to read session log line {line_no}: {error}"
                ))
            })?;
            if line.trim().is_empty() {
                continue;
            }
            total_entries += 1;
            let event: SessionEvent = serde_json::from_str(&line).map_err(|error| {
                ServiceError::Serialization(format!(
                    "invalid session log entry on line {line_no}: {error}"
                ))
            })?;
            match (&event.prev_sha256, &event.entry_sha256) {
                (None, None) => {
                    if seen_hashed {
                        // Legacy unhashed entries are only valid as a prefix before hash-chaining began.
                        if first_broken_line.is_none() {
                            first_broken_line = Some(line_no);
                        }
                    } else {
                        legacy_entries += 1;
                    }
                }
                (Some(prev), Some(entry_hash)) => {
                    seen_hashed = true;
                    let recomputed = compute_entry_hash(&event, prev)?;
                    if prev != &expected_prev || &recomputed != entry_hash {
                        if first_broken_line.is_none() {
                            first_broken_line = Some(line_no);
                        }
                    } else {
                        verified_entries += 1;
                    }
                    expected_prev = entry_hash.clone();
                    head_sha256 = Some(entry_hash.clone());
                }
                _ => {
                    if first_broken_line.is_none() {
                        first_broken_line = Some(line_no);
                    }
                }
            }
        }

        Ok(AuditChainReport {
            path: path_str,
            total_entries,
            verified_entries,
            legacy_entries,
            valid: first_broken_line.is_none(),
            first_broken_line,
            head_sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hash_chain_verifies_valid_log_and_detects_tampering() {
        let dir = tempdir().expect("tempdir");
        let logger = SessionLogger::new(dir.path());
        let mut m1 = BTreeMap::new();
        m1.insert("path".to_string(), "a.db".to_string());
        logger.log(None, "open", m1).expect("log 1");
        let mut m2 = BTreeMap::new();
        m2.insert("rows".to_string(), "42".to_string());
        logger.log(None, "export", m2).expect("log 2");

        let ok_report = logger.verify_chain().expect("verify ok");
        assert!(ok_report.valid);
        assert_eq!(ok_report.total_entries, 2);
        assert_eq!(ok_report.verified_entries, 2);
        assert!(ok_report.head_sha256.is_some());

        // Tamper line 1
        let raw = fs::read_to_string(logger.path()).expect("read raw");
        let tampered = raw.replacen("a.db", "b.db", 1);
        fs::write(logger.path(), tampered).expect("write tampered");

        let bad_report = logger.verify_chain().expect("verify bad");
        assert!(!bad_report.valid);
        assert_eq!(bad_report.first_broken_line, Some(1));
    }

    #[test]
    fn hash_chain_rejects_unhashed_entry_after_hashed_entries() {
        let dir = tempdir().expect("tempdir");
        let logger = SessionLogger::new(dir.path());
        logger.log(None, "open", BTreeMap::new()).expect("log 1");
        let legacy_line =
            r#"{"ts_utc":"2026-12-16T00:00:00Z","source_id":null,"kind":"injected","meta":{}}"#;
        let mut f = OpenOptions::new()
            .append(true)
            .open(logger.path())
            .expect("open log");
        writeln!(f, "{legacy_line}").expect("append legacy");
        let report = logger.verify_chain().expect("verify");
        assert!(!report.valid);
        assert_eq!(report.first_broken_line, Some(2));
    }
}
