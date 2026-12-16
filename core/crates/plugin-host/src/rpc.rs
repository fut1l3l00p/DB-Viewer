//! Independent-process JSON-RPC 2.0 plugin host over stdio (`Content-Length` framing).
//!
//! Isolates copyleft format parsers (Berkeley DB AGPL, libesedb LGPL), heavy
//! C++ engines (Realm), key-derivation helpers (WeChat/QQ/WhatsApp), and
//! per-App timeline plugins in separate OS processes.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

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
                manifest.root_dir = dir;
                out.push(manifest);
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

/// Active stdio JSON-RPC 2.0 client connected to a single plugin process.
pub struct JsonRpcPluginClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicU64,
}

impl JsonRpcPluginClient {
    pub fn spawn(manifest: &PluginManifest) -> Result<Self, String> {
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
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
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

    fn read_frame(&mut self) -> Result<Value, String> {
        let mut content_length: Option<usize> = None;
        loop {
            let mut line = String::new();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("read rpc header: {e}"))?;
            if n == 0 {
                return Err("plugin closed stdout unexpectedly".to_string());
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
                content_length = rest.trim().parse::<usize>().ok();
            }
        }

        let len = content_length
            .ok_or_else(|| "missing Content-Length header in plugin message".to_string())?;
        let mut resp_buf = vec![0u8; len];
        self.stdout
            .read_exact(&mut resp_buf)
            .map_err(|e| format!("read rpc body: {e}"))?;
        serde_json::from_slice(&resp_buf).map_err(|e| format!("decode rpc message: {e}"))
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
    /// initiated by the plugin over the same bidirectional stdio channel.
    pub fn call_with_host<F>(
        &mut self,
        method: &str,
        params: Value,
        mut on_host_call: F,
    ) -> Result<Value, String>
    where
        F: FnMut(&str, Value) -> Result<Value, String>,
    {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.write_frame(&req)?;

        let mut callbacks = 0usize;
        loop {
            let msg = self.read_frame()?;
            // Reverse request from plugin -> host (has a `method` field).
            if let Some(cb_method) = msg.get("method").and_then(Value::as_str) {
                callbacks += 1;
                if callbacks > MAX_HOST_CALLBACKS {
                    return Err(format!(
                        "plugin exceeded maximum host callbacks ({MAX_HOST_CALLBACKS})"
                    ));
                }
                let cb_id = msg.get("id").cloned();
                let cb_params = msg.get("params").cloned().unwrap_or(Value::Null);
                let result = on_host_call(cb_method, cb_params);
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
                    self.write_frame(&reply)?;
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
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
