use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tauri::ipc::{Channel, InvokeResponseBody, IpcResponse, Response};

const WARMUP: usize = 1;
const ITERATIONS: usize = 5;
const CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Serialize)]
struct JsonWire<'a> {
    data: &'a str,
}

#[derive(Deserialize)]
struct JsonWireOwned {
    data: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn make_payload(size: usize) -> Vec<u8> {
    // Deterministic pseudo-random-ish bytes (xorshift64*) to avoid trivial patterns.
    let mut out = Vec::with_capacity(size);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    while out.len() < size {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let x = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let take = (size - out.len()).min(8);
        out.extend_from_slice(&x.to_le_bytes()[..take]);
    }
    out
}

fn lock_versions(packages: &[&str]) -> std::collections::BTreeMap<String, Vec<String>> {
    let lock = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock"))
        .unwrap_or_default();
    let mut map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut current_name: Option<String> = None;
    for line in lock.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            current_name = None;
        } else if let Some(v) = t.strip_prefix("name = \"") {
            current_name = Some(v.trim_end_matches('"').to_string());
        } else if let Some(v) = t.strip_prefix("version = \"") {
            let ver = v.trim_end_matches('"').to_string();
            if let Some(name) = &current_name {
                if packages.contains(&name.as_str()) {
                    let entry = map.entry(name.clone()).or_default();
                    if !entry.contains(&ver) {
                        entry.push(ver);
                    }
                }
            }
        }
    }
    map
}

fn license_check(manifest: &PathBuf) -> Value {
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--offline",
            "--manifest-path",
        ])
        .arg(manifest)
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let meta: Value = match serde_json::from_slice(&out.stdout) {
                Ok(v) => v,
                Err(e) => return json!({ "error": format!("parse cargo metadata: {e}") }),
            };
            let packages = meta
                .get("packages")
                .and_then(|p| p.as_array())
                .cloned()
                .unwrap_or_default();
            let mut flagged = Vec::new();
            let mut mpl = Vec::new();
            for pkg in &packages {
                let name = pkg.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let version = pkg.get("version").and_then(|v| v.as_str()).unwrap_or("");
                let license = pkg
                    .get("license")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let upper = license.to_uppercase();
                if upper.contains("GPL") {
                    let permissive_alternative = upper.contains("MIT") || upper.contains("APACHE");
                    flagged.push(json!({
                        "name": name,
                        "version": version,
                        "license": license,
                        "has_permissive_alternative": permissive_alternative,
                    }));
                } else if upper.contains("MPL") {
                    mpl.push(json!({ "name": name, "version": version, "license": license }));
                }
            }
            let pure_copyleft: Vec<&Value> = flagged
                .iter()
                .filter(|v| v["has_permissive_alternative"] == json!(false))
                .collect();
            json!({
                "method": "cargo metadata --format-version 1 --offline",
                "total_packages": packages.len(),
                "gpl_lgpl_agpl_mentions": flagged,
                "pure_copyleft_offenders": pure_copyleft,
                "has_gpl_lgpl_agpl": !flagged.is_empty(),
                "has_pure_copyleft": !pure_copyleft.is_empty(),
                "pure_copyleft_count": pure_copyleft.len(),
                "mpl_mentions": mpl,
                "note": "LGPL mentions are optional alternatives in 'MIT OR Apache-2.0 OR LGPL-2.1-or-later' (r-efi); MIT/Apache can be selected."
            })
        }
        Ok(out) => json!({
            "error": format!("cargo metadata failed with status {}", out.status),
            "stderr": String::from_utf8_lossy(&out.stderr),
        }),
        Err(e) => json!({ "error": format!("failed to spawn cargo metadata: {e}") }),
    }
}

fn avg_ms(times: &[f64]) -> f64 {
    times.iter().sum::<f64>() / times.len() as f64
}

fn main() {
    let root = repo_root();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");

    let mut sizes = Vec::new();
    for mb in [1usize, 16, 64] {
        let payload_bytes = mb * 1024 * 1024;
        let payload = make_payload(payload_bytes);
        let payload_mb = payload_bytes as f64 / (1024.0 * 1024.0);

        // ---- a) json_base64 ----
        let mut encode_ms = Vec::new();
        let mut decode_ms = Vec::new();
        let mut total_ms = Vec::new();
        let mut json_wire_bytes = 0usize;
        for iter in 0..(WARMUP + ITERATIONS) {
            let t0 = Instant::now();
            let encoded = STANDARD.encode(&payload);
            let wire = serde_json::to_vec(&JsonWire { data: &encoded }).expect("serialize json");
            let t1 = Instant::now();
            let parsed: JsonWireOwned = serde_json::from_slice(&wire).expect("deserialize json");
            let decoded = STANDARD.decode(parsed.data.as_bytes()).expect("base64 decode");
            let t2 = Instant::now();
            if decoded.len() != payload.len() || decoded.first() != payload.first() || decoded.last() != payload.last() {
                panic!("json_base64 roundtrip mismatch");
            }
            if iter >= WARMUP {
                encode_ms.push((t1 - t0).as_secs_f64() * 1000.0);
                decode_ms.push((t2 - t1).as_secs_f64() * 1000.0);
                total_ms.push((t2 - t0).as_secs_f64() * 1000.0);
                json_wire_bytes = wire.len();
            }
            drop(wire);
            drop(encoded);
            drop(decoded);
        }
        let avg_encode = avg_ms(&encode_ms);
        let avg_decode = avg_ms(&decode_ms);
        let avg_total = avg_ms(&total_ms);

        // ---- b) tauri_ipc_response_raw ----
        let mut raw_ms = Vec::new();
        let mut raw_wire_bytes = 0usize;
        let mut buf = payload.clone();
        for iter in 0..(WARMUP + ITERATIONS) {
            let t0 = Instant::now();
            let response = Response::new(buf);
            let body = response.body().expect("response body");
            let consumed = match body {
                InvokeResponseBody::Raw(v) => {
                    let len = v.len();
                    buf = v;
                    len
                }
                InvokeResponseBody::Json(_) => panic!("expected Raw response body"),
            };
            let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
            if consumed != payload_bytes {
                panic!("response_raw length mismatch");
            }
            if iter >= WARMUP {
                raw_ms.push(elapsed);
                raw_wire_bytes = consumed;
            }
        }
        drop(buf);

        // ---- c) tauri_ipc_channel_raw ----
        let received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&received);
        let channel: Channel<InvokeResponseBody> = Channel::new(move |message: InvokeResponseBody| {
            match message {
                InvokeResponseBody::Raw(bytes) => {
                    counter.fetch_add(bytes.len(), Ordering::Relaxed);
                }
                InvokeResponseBody::Json(s) => {
                    counter.fetch_add(s.len(), Ordering::Relaxed);
                }
            }
            Ok(())
        });
        let mut channel_ms = Vec::new();
        let mut channel_wire_bytes = 0usize;
        let chunk_count = payload_bytes.div_ceil(CHUNK_SIZE);
        for iter in 0..(WARMUP + ITERATIONS) {
            received.store(0, Ordering::Relaxed);
            let t0 = Instant::now();
            for chunk in payload.chunks(CHUNK_SIZE) {
                let owned = chunk.to_vec();
                channel
                    .send(InvokeResponseBody::Raw(owned))
                    .expect("channel send");
            }
            let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
            let got = received.load(Ordering::Relaxed);
            if got != payload_bytes {
                panic!("channel received {got} bytes, expected {payload_bytes}");
            }
            if iter >= WARMUP {
                channel_ms.push(elapsed);
                channel_wire_bytes = got;
            }
        }
        let avg_channel = avg_ms(&channel_ms);

        sizes.push(json!({
            "payload_mb": mb,
            "payload_bytes": payload_bytes,
            "json_base64": {
                "encode_ms": avg_encode,
                "decode_ms": avg_decode,
                "total_ms": avg_total,
                "wire_bytes": json_wire_bytes,
                "wire_expansion_ratio": json_wire_bytes as f64 / payload_bytes as f64,
                "encode_mb_s": payload_mb / (avg_encode / 1000.0),
                "mb_s": payload_mb / (avg_total / 1000.0),
                "note": "encode_ms = base64 encode + serde_json::to_vec; decode_ms = serde_json::from_slice + base64 decode; mb_s = payload throughput over full encode+decode."
            },
            "tauri_ipc_response_raw": {
                "ms": avg_ms(&raw_ms),
                "wire_bytes": raw_wire_bytes,
                "mb_s": payload_mb / (avg_ms(&raw_ms) / 1000.0),
                "note": "Response::new(Vec) -> IpcResponse::body() -> consume InvokeResponseBody::Raw (ownership move, no copy; excludes webview transport)."
            },
            "tauri_ipc_channel_raw": {
                "ms": avg_channel,
                "wire_bytes": channel_wire_bytes,
                "mb_s": payload_mb / (avg_channel / 1000.0),
                "chunk_size_bytes": CHUNK_SIZE,
                "chunks": chunk_count,
                "note": "Timing includes chunk Vec allocation/copy plus Channel::send(InvokeResponseBody::Raw) callback accounting (excludes webview transport)."
            }
        }));
    }

    let all_versions = lock_versions(&["tauri", "base64", "serde", "serde_json"]);
    let pick = |name: &str, prefix: &str| -> Value {
        all_versions
            .get(name)
            .and_then(|vs| vs.iter().find(|v| v.starts_with(prefix)))
            .map(|v| Value::String(v.clone()))
            .unwrap_or(Value::Null)
    };
    let crate_versions = json!({
        "tauri": pick("tauri", "2."),
        "base64": pick("base64", "0.22."),
        "serde": pick("serde", "1."),
        "serde_json": pick("serde_json", "1."),
        "all_lock_versions": all_versions,
    });

    let results = json!({
        "spike": "spike3-tauri-ipc",
        "crate_versions": crate_versions,
        "config": {
            "payload_sizes_mb": [1, 16, 64],
            "iterations": ITERATIONS,
            "warmup": WARMUP,
            "chunk_size_mb": 1,
            "profile": "release"
        },
        "license_check": license_check(&manifest),
        "results": sizes,
    });

    let out_path = root.join("_work").join("spike3_results.json");
    fs::write(&out_path, serde_json::to_string_pretty(&results).expect("serialize results"))
        .expect("write spike3_results.json");
    println!("wrote {}", out_path.display());
}
