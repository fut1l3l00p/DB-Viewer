//! Independent-process JSON-RPC 2.0 plugin host over stdio (`Content-Length` framing).
//!
//! Isolates copyleft format parsers (Berkeley DB AGPL, libesedb LGPL), heavy
//! C++ engines (Realm), key-derivation helpers (WeChat/QQ/WhatsApp), and
//! per-App timeline plugins in separate OS processes.
//!
//! Enforces strict header/frame size limits and per-call timeouts to prevent
//! hanging or misbehaving plugins from blocking the host or causing OOM.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use ts_rs::TS;

/// Manifest (`manifest.json`) describing an installed out-of-process plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String, // "format" | "decoder" | "key_helper" | "app_timeline"
    pub license: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default)]
    pub description_zh: String,
    #[serde(skip)]
    pub root_dir: PathBuf,
}

impl PluginManifest {
    /// Basic structural validation before spawning an external process.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.contains('\0') {
            return Err("plugin manifest has empty or invalid 'id'".to_string());
        }
        if self.command.trim().is_empty() || self.command.contains('\0') {
            return Err(format!(
                "plugin '{}' manifest has empty or invalid 'command'",
                self.id
            ));
        }
        Ok(())
    }
}

/// Discover plugin manifests from `<plugins_dir>/*/manifest.json`.
pub fn discover_plugins(plugins_dir: &Path) -> Vec<PluginManifest> {
    let Ok(entries) = fs::read_dir(plugins_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("manifest.json");
        if let Ok(raw) = fs::read_to_string(&manifest_path) {
            if let Ok(mut manifest) = serde_json::from_str::<PluginManifest>(&raw) {
                if manifest.validate().is_ok() {
                    manifest.root_dir = dir;
                    out.push(manifest);
                }
            }
        }
    }
    out
}

/// Host capabilities advertised to plugins when bidirectional RPC is enabled.
pub const HOST_CAPABILITIES: [&str; 3] = [
    "host.sqlite.query",
    "host.blob.decode",
    "host.timestamp.decode",
];

const MAX_HOST_CALLBACKS: usize = 4096;
/// Hard cap on a single JSON-RPC frame body from a plugin (32 MiB).
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_HEADER_LINES: usize = 32;
const MAX_HEADER_LINE_BYTES: usize = 4096;
/// Default wall-clock timeout for a single plugin RPC invocation.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(60);

fn read_frame_bounded<R: BufRead>(reader: &mut R) -> Result<Value, String> {
    let mut content_length: Option<usize> = None;
    let mut header_lines = 0usize;
    loop {
        header_lines += 1;
        if header_lines > MAX_HEADER_LINES {
            return Err(format!(
                "plugin exceeded maximum RPC header lines ({MAX_HEADER_LINES})"
            ));
        }
        let mut raw_line = Vec::new();
        let mut limited = reader.by_ref().take((MAX_HEADER_LINE_BYTES + 1) as u64);
        let n = limited
            .read_until(b'\n', &mut raw_line)
            .map_err(|e| format!("read rpc header: {e}"))?;
        if n == 0 {
            return Err("plugin closed stdout unexpectedly".to_string());
        }
        if raw_line.len() > MAX_HEADER_LINE_BYTES {
            return Err(format!(
                "plugin RPC header line exceeded {MAX_HEADER_LINE_BYTES} bytes"
            ));
        }
        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            let parsed = rest
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header in plugin message".to_string())?;
            if parsed > MAX_FRAME_BYTES {
                return Err(format!(
                    "plugin frame Content-Length ({parsed} B) exceeds maximum allowed ({MAX_FRAME_BYTES} B)"
                ));
            }
            content_length = Some(parsed);
        }
    }

    let len = content_length
        .ok_or_else(|| "missing Content-Length header in plugin message".to_string())?;
    let mut resp_buf = vec![0u8; len];
    reader
        .read_exact(&mut resp_buf)
        .map_err(|e| format!("read rpc body: {e}"))?;
    serde_json::from_slice(&resp_buf).map_err(|e| format!("decode rpc message: {e}"))
}

/// Active stdio JSON-RPC 2.0 client connected to a single plugin process.
pub struct JsonRpcPluginClient {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Result<Value, String>>,
    next_id: AtomicU64,
}

impl JsonRpcPluginClient {
    pub fn spawn(manifest: &PluginManifest) -> Result<Self, String> {
        manifest.validate()?;
        let mut cmd = Command::new(&manifest.command);
        cmd.args(&manifest.args)
            .current_dir(&manifest.root_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn plugin '{}': {e}", manifest.id))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "plugin stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "plugin stdout unavailable".to_string())?;

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let frame = read_frame_bounded(&mut reader);
                let is_err = frame.is_err();
                if tx.send(frame).is_err() || is_err {
                    break;
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            rx,
            next_id: AtomicU64::new(1),
        })
    }

    fn write_frame(&mut self, msg: &Value) -> Result<(), String> {
        let body = serde_json::to_vec(msg).map_err(|e| format!("encode rpc message: {e}"))?;
        let header = format!("Content-Length: {}\r\n\r\n", body.len());
        self.stdin
            .write_all(header.as_bytes())
            .and_then(|_| self.stdin.write_all(&body))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("write rpc message: {e}"))
    }

    fn kill_child(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Send a JSON-RPC 2.0 request using `Content-Length` framing and wait for the response.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.call_with_host(method, params, |cb_method, _| {
            Err(format!(
                "host callback '{cb_method}' is not enabled for one-way RPC call"
            ))
        })
    }

    /// Send a JSON-RPC 2.0 request while servicing reverse `host.*` callbacks
    /// over the same bidirectional stdio channel, bounded by [`DEFAULT_CALL_TIMEOUT`].
    pub fn call_with_host<F>(
        &mut self,
        method: &str,
        params: Value,
        on_host_call: F,
    ) -> Result<Value, String>
    where
        F: FnMut(&str, Value) -> Result<Value, String>,
    {
        self.call_with_host_timeout(method, params, DEFAULT_CALL_TIMEOUT, on_host_call)
    }

    /// Send a JSON-RPC 2.0 request with an explicit wall-clock timeout.
    pub fn call_with_host_timeout<F>(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        mut on_host_call: F,
    ) -> Result<Value, String>
    where
        F: FnMut(&str, Value) -> Result<Value, String>,
    {
        self.call_with_host_deadline(method, params, timeout, |m, p, _deadline| {
            on_host_call(m, p)
        })
    }

    /// Send a JSON-RPC 2.0 request with an explicit wall-clock timeout, passing
    /// the shared [`Instant`] deadline into each reverse host callback so slow
    /// host operations (e.g. `host.sqlite.query`) can be interrupted on time.
    pub fn call_with_host_deadline<F>(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        mut on_host_call: F,
    ) -> Result<Value, String>
    where
        F: FnMut(&str, Value, Instant) -> Result<Value, String>,
    {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        if let Err(err) = self.write_frame(&req) {
            self.kill_child();
            return Err(err);
        }

        let deadline = Instant::now() + timeout;
        let mut callbacks = 0usize;
        loop {
            let now = Instant::now();
            if now >= deadline {
                self.kill_child();
                return Err(format!(
                    "plugin RPC call '{method}' timed out after {} ms",
                    timeout.as_millis()
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            let msg = match self.rx.recv_timeout(remaining) {
                Ok(Ok(val)) => val,
                Ok(Err(err)) => {
                    self.kill_child();
                    return Err(err);
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.kill_child();
                    return Err(format!(
                        "plugin RPC call '{method}' timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.kill_child();
                    return Err("plugin closed stdout unexpectedly".to_string());
                }
            };

            // Reverse request from plugin -> host (has a `method` field).
            if let Some(cb_method) = msg.get("method").and_then(Value::as_str) {
                callbacks += 1;
                if callbacks > MAX_HOST_CALLBACKS {
                    self.kill_child();
                    return Err(format!(
                        "plugin exceeded maximum host callbacks ({MAX_HOST_CALLBACKS})"
                    ));
                }
                let cb_id = msg.get("id").cloned();
                let cb_params = msg.get("params").cloned().unwrap_or(Value::Null);
                let result = on_host_call(cb_method, cb_params, deadline);
                if Instant::now() >= deadline {
                    self.kill_child();
                    return Err(format!(
                        "plugin RPC call '{method}' timed out during host callback '{cb_method}' after {} ms",
                        timeout.as_millis()
                    ));
                }
                if let Some(reply_id) = cb_id {
                    let reply = match result {
                        Ok(val) => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": reply_id,
                            "result": val,
                        }),
                        Err(err_msg) => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": reply_id,
                            "error": {
                                "code": -32000,
                                "message": err_msg,
                            },
                        }),
                    };
                    if let Err(err) = self.write_frame(&reply) {
                        self.kill_child();
                        return Err(err);
                    }
                }
                continue;
            }

            // Response to our original request.
            if let Some(err) = msg.get("error") {
                return Err(format!("plugin rpc error: {err}"));
            }
            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

impl Drop for JsonRpcPluginClient {
    fn drop(&mut self) {
        self.kill_child();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rejects_oversized_content_length_without_allocating() {
        let header = format!("Content-Length: {}\r\n\r\n{{}}", MAX_FRAME_BYTES + 1);
        let mut cursor = Cursor::new(header.into_bytes());
        let err = read_frame_bounded(&mut cursor).unwrap_err();
        assert!(err.contains("exceeds maximum allowed"), "got: {err}");
    }

    #[test]
    fn rejects_invalid_json_frame() {
        let payload = b"Content-Length: 5\r\n\r\n{bad!";
        let mut cursor = Cursor::new(payload.to_vec());
        let err = read_frame_bounded(&mut cursor).unwrap_err();
        assert!(err.contains("decode rpc message"), "got: {err}");
    }

    #[test]
    fn hanging_plugin_times_out_and_is_killed() {
        let dir = std::env::temp_dir();
        let manifest = PluginManifest {
            id: "hang-test".to_string(),
            name: "Hang Test".to_string(),
            version: "0.1.0".to_string(),
            kind: "format".to_string(),
            license: "MIT".to_string(),
            command: "python".to_string(),
            args: vec!["-c".to_string(), "import time; time.sleep(30)".to_string()],
            formats: vec![],
            description_zh: String::new(),
            root_dir: dir,
        };
        let Ok(mut client) = JsonRpcPluginClient::spawn(&manifest) else {
            return;
        };
        let err = client
            .call_with_host_timeout(
                "plugin.info",
                Value::Null,
                Duration::from_millis(250),
                |_, _| Ok(Value::Null),
            )
            .unwrap_err();
        assert!(
            err.contains("timed out"),
            "expected timeout error, got: {err}"
        );
    }

    #[test]
    fn v2_07_slow_host_callback_triggers_deadline_timeout_and_kills_plugin() {
        let dir = std::env::temp_dir();
        // Minimal Python script that reads one LSP-framed request and immediately
        // issues a reverse host callback `host.sqlite.query`.
        let py = r#"
import json, sys
hdr = b""
while not hdr.endswith(b"\r\n\r\n"):
    ch = sys.stdin.buffer.read(1)
    if not ch: sys.exit(0)
    hdr += ch
n = int([l for l in hdr.decode().split("\r\n") if l.lower().startswith("content-length:")][0].split(":")[1].strip())
sys.stdin.buffer.read(n)
cb = json.dumps({"jsonrpc":"2.0","id":99,"method":"host.sqlite.query","params":{}}).encode()
sys.stdout.buffer.write(f"Content-Length: {len(cb)}\r\n\r\n".encode() + cb)
sys.stdout.buffer.flush()
import time; time.sleep(30)
"#;
        let manifest = PluginManifest {
            id: "slow-cb-test".to_string(),
            name: "Slow CB Test".to_string(),
            version: "0.1.0".to_string(),
            kind: "format".to_string(),
            license: "MIT".to_string(),
            command: "python".to_string(),
            args: vec!["-c".to_string(), py.to_string()],
            formats: vec![],
            description_zh: String::new(),
            root_dir: dir,
        };
        let Ok(mut client) = JsonRpcPluginClient::spawn(&manifest) else {
            return;
        };
        let err = client
            .call_with_host_deadline(
                "plugin.info",
                Value::Null,
                Duration::from_millis(1000),
                |_method, _params, deadline| {
                    // Simulate a slow host callback that checks deadline.
                    while Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err("host callback deadline exceeded".to_string())
                },
            )
            .unwrap_err();
        assert!(
            err.contains("timed out during host callback")
                || err.contains("plugin RPC call 'plugin.info' timed out")
                || err.contains("timed out after"),
            "expected deadline/RPC timeout error, got: {err}"
        );
    }
}
