//! Thread-safe append-only JSONL session logger.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{SecondsFormat, Utc};
use forensic_db_service::{ServiceError, SessionEvent, SourceId};

#[derive(Debug, Clone)]
pub struct SessionLogger {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl SessionLogger {
    pub fn new(sidecar_root: impl AsRef<Path>) -> Self {
        Self {
            path: sidecar_root.as_ref().join("sessions.jsonl"),
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn log(
        &self,
        source_id: Option<SourceId>,
        kind: &str,
        meta: BTreeMap<String, String>,
    ) -> Result<SessionEvent, ServiceError> {
        let event = SessionEvent {
            ts_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            source_id,
            kind: kind.to_string(),
            meta,
        };
        let line = serde_json::to_string(&event)?;

        let _guard = self
            .lock
            .lock()
            .map_err(|_| ServiceError::Internal("session log lock poisoned".to_string()))?;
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
}
