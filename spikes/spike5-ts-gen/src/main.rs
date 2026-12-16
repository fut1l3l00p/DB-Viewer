use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use specta::Type as SpectaType;
use ts_rs::TS;

#[derive(Debug, Clone, Serialize, Deserialize, TS, SpectaType)]
#[ts(export)]
pub enum ViewMode {
    MainWithWal,
    MainOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS, SpectaType)]
#[ts(export)]
#[serde(tag = "kind", content = "value")]
pub enum CellValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    BlobRef {
        id: String,
        len: u64,
        preview_hex: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, TS, SpectaType)]
#[ts(export)]
pub struct PageResult<T> {
    pub rows: Vec<T>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub total_estimate: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS, SpectaType)]
#[ts(export)]
pub struct FilterDiagnostic {
    pub message: String,
    pub span_start: usize,
    pub span_end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS, SpectaType)]
#[ts(export)]
pub struct SessionEvent {
    pub ts_utc: String,
    pub kind: String,
    pub meta: BTreeMap<String, String>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn lock_versions(packages: &[&str]) -> serde_json::Map<String, Value> {
    let lock = fs::read_to_string(repo_root().join("Cargo.lock")).unwrap_or_default();
    let mut map = serde_json::Map::new();
    // Spike workspace has its own lock file; read that first.
    let spike_lock =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock"))
            .unwrap_or(lock);
    let mut current_name: Option<String> = None;
    for line in spike_lock.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            current_name = None;
        } else if let Some(v) = t.strip_prefix("name = \"") {
            current_name = Some(v.trim_end_matches('"').to_string());
        } else if let Some(v) = t.strip_prefix("version = \"") {
            let ver = v.trim_end_matches('"').to_string();
            if let Some(name) = &current_name {
                if packages.contains(&name.as_str()) && !map.contains_key(name) {
                    map.insert(name.clone(), Value::String(ver));
                }
            }
        }
    }
    map
}

fn main() {
    let root = repo_root();
    let ts_rs_dir = root.join("_work").join("spike5_ts_rs");
    let _ = fs::remove_dir_all(&ts_rs_dir);
    fs::create_dir_all(&ts_rs_dir).expect("create ts-rs output dir");

    // ---- ts-rs export ----
    let mut ts_rs_errors: Vec<String> = Vec::new();
    macro_rules! export_ts {
        ($ty:ty) => {
            if let Err(e) = <$ty>::export_all_to(&ts_rs_dir) {
                ts_rs_errors.push(format!("{}: {e}", stringify!($ty)));
            }
        };
    }
    export_ts!(ViewMode);
    export_ts!(CellValue);
    export_ts!(PageResult<CellValue>);
    export_ts!(FilterDiagnostic);
    export_ts!(SessionEvent);

    // Also attempt to export the generic declaration itself if supported.
    let generic_ts = <PageResult<CellValue>>::export_to_string();
    let generic_ts_result = match &generic_ts {
        Ok(s) => json!({ "ok": true, "string": s }),
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    };

    let mut ts_rs_files = serde_json::Map::new();
    if let Ok(entries) = fs::read_dir(&ts_rs_dir) {
        let mut names: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        names.sort();
        for p in names {
            let content = fs::read_to_string(&p).unwrap_or_default();
            let fname = p.file_name().unwrap().to_string_lossy().to_string();
            ts_rs_files.insert(fname, Value::String(content));
        }
    }

    let ts_rs_succeeded = ts_rs_errors.is_empty() && !ts_rs_files.is_empty();

    // ---- Specta export ----
    let specta_path = root.join("_work").join("spike5_specta.ts");
    let types = specta::Types::default()
        .register::<ViewMode>()
        .register::<CellValue>()
        .register::<PageResult<CellValue>>()
        .register::<FilterDiagnostic>()
        .register::<SessionEvent>();
    let default_export_error: Option<String> =
        match specta_typescript::Typescript::default().export_to(
            &specta_path,
            &types,
            specta_serde::Format,
        ) {
            Ok(()) => None,
            Err(e) => Some(e.to_string()),
        };
    let mut specta_error: Option<String> = None;
    let mut used_semantic_config = false;
    if default_export_error.is_none() {
        // Default export already succeeded.
    } else {
        // Configure lossless bigints (replacement for removed BigIntExportBehavior::BigInt).
        let config = specta_typescript::semantic::Configuration::default()
            .enable_lossless_bigints();
        let mapped = config.apply_types(&types);
        match specta_typescript::Typescript::default().export_to(
            &specta_path,
            &mapped,
            specta_serde::Format,
        ) {
            Ok(()) => used_semantic_config = true,
            Err(e) => specta_error = Some(e.to_string()),
        }
    }
    let specta_content = fs::read_to_string(&specta_path).unwrap_or_default();
    let specta_succeeded = specta_error.is_none() && !specta_content.is_empty();

    // Inspect output snippets for key representations.
    let ts_rs_cell = ts_rs_files
        .iter()
        .filter(|(k, _)| k.contains("CellValue"))
        .map(|(_, v)| v.as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let ts_rs_page = ts_rs_files
        .iter()
        .filter(|(k, _)| k.contains("PageResult"))
        .map(|(_, v)| v.as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let ts_rs_session = ts_rs_files
        .iter()
        .filter(|(k, _)| k.contains("SessionEvent"))
        .map(|(_, v)| v.as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join("\n");

    let versions = lock_versions(&[
        "serde",
        "serde_json",
        "ts-rs",
        "specta",
        "specta-serde",
        "specta-typescript",
    ]);

    let results = json!({
        "spike": "spike5-ts-gen",
        "resolved_versions": Value::Object(versions.clone()),
        "ts_rs": {
            "export_succeeded": ts_rs_succeeded,
            "errors": ts_rs_errors,
            "output_dir": "_work/spike5_ts_rs",
            "files": Value::Object(ts_rs_files),
            "bigint_representation": {
                "i64": extract_type(&ts_rs_cell, "\"kind\": \"Int\", \"value\": "),
                "u64": extract_type(&ts_rs_page, "total_estimate: "),
                "contains_bigint": ts_rs_cell.contains("bigint") || ts_rs_page.contains("bigint"),
                "contains_number": ts_rs_cell.contains("number") || ts_rs_page.contains("number"),
            },
            "generic_handling": {
                "export_to_string": generic_ts_result,
                "page_result_generated": ts_rs_page,
            },
            "tagged_enum_output": ts_rs_cell,
            "key_observations": {
                "session_event": ts_rs_session,
            },
            "snippet": ts_rs_cell,
        },
        "specta": {
            "export_succeeded": specta_succeeded,
            "default_config_export_error": default_export_error,
            "used_semantic_lossless_bigints_config": used_semantic_config,
            "error": specta_error,
            "output_file": "_work/spike5_specta.ts",
            "generated": specta_content,
            "bigint_representation": {
                "contains_bigint": specta_content.contains("bigint"),
                "contains_number": specta_content.contains("number"),
                "default_config_error": default_export_error,
                "lossless_bigint_config_used": used_semantic_config,
                "i64_maps_to_bigint": specta_content.contains("kind: \"Int\"; value: bigint"),
                "usize_maps_to_bigint": specta_content.contains("span_start: bigint"),
                "f64_maps_to_number_or_null": specta_content.contains("Float\"; value: number | null"),
                "int_line": specta_content.lines().find(|l| l.contains("Int") || l.contains("kind")).map(|s| s.to_string()),
            },
            "generic_handling": {
                "page_result_in_output": specta_content.contains("PageResult"),
                "output_lines": specta_content.lines().filter(|l| l.contains("PageResult")).collect::<Vec<_>>(),
            },
            "tagged_enum_output": specta_content.lines().filter(|l| l.contains("CellValue") || l.contains("kind") || l.contains("BlobRef")).collect::<Vec<_>>().join("\n"),
            "snippet": specta_content,
        },
        "comparison": {
            "ts_rs_export_succeeded": ts_rs_succeeded,
            "specta_export_succeeded": specta_succeeded,
            "ts_rs_generic_export_succeeded": generic_ts.is_ok(),
        }
    });

    let out_path = root.join("_work").join("spike5_results.json");
    fs::write(&out_path, serde_json::to_string_pretty(&results).unwrap()).expect("write results");
    println!("ts_rs_succeeded={ts_rs_succeeded} specta_succeeded={specta_succeeded}");
    println!("wrote {}", out_path.display());
}

fn extract_type(text: &str, marker: &str) -> Value {
    if let Some(pos) = text.find(marker) {
        let rest = &text[pos + marker.len()..];
        let ty: String = rest
            .chars()
            .take_while(|c| !matches!(c, ',' | ' ' | '|' | '}'))
            .collect();
        json!({ "marker": marker, "type": ty })
    } else {
        Value::Null
    }
}
