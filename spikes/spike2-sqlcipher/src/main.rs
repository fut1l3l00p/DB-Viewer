use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::path::Path;

const CORRECT_KEY: &str = "forensic-spike2-key";
const WRONG_KEY: &str = "wrong-key";
const RAW_HEX_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Serialize)]
struct CheckResult {
    name: &'static str,
    pass: bool,
    error: Option<String>,
    details: serde_json::Value,
}

#[derive(Serialize)]
struct Report {
    os: &'static str,
    arch: &'static str,
    cipher_version: Option<String>,
    all_passed: bool,
    checks: Vec<CheckResult>,
}

fn open_ro(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
}

fn check1(dir: &Path) -> (CheckResult, Option<String>) {
    let db_path = dir.join("secrets.db");
    let result = (|| -> Result<(String, serde_json::Value), String> {
        let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.execute_batch(&format!("PRAGMA key = '{CORRECT_KEY}';"))
            .map_err(|e| format!("PRAGMA key failed: {e}"))?;

        let version: String = conn
            .query_row("PRAGMA cipher_version;", [], |r| r.get(0))
            .map_err(|e| format!("PRAGMA cipher_version failed: {e}"))?;
        if version.trim().is_empty() {
            return Err("PRAGMA cipher_version returned empty string".to_string());
        }

        conn.execute_batch(
            "CREATE TABLE secrets(id INT, msg TEXT);\n\
             INSERT INTO secrets(id, msg) VALUES (1, 'alpha');\n\
             INSERT INTO secrets(id, msg) VALUES (2, 'beta');",
        )
        .map_err(|e| format!("schema/data write failed: {e}"))?;

        let count: i64 = conn
            .query_row("SELECT count(*) FROM secrets;", [], |r| r.get(0))
            .map_err(|e| format!("post-write count failed: {e}"))?;
        drop(conn);

        let header = std::fs::read(&db_path)
            .map_err(|e| format!("read db file failed: {e}"))?;
        let is_plain_sqlite = header.starts_with(b"SQLite format 3\0");

        let details = serde_json::json!({
            "db_file": "secrets.db",
            "cipher_version": version,
            "rows_written": count,
            "plain_sqlite_header_present": is_plain_sqlite,
            "first_16_bytes_hex": header.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>(),
        });
        Ok((version, details))
    })();

    match result {
        Ok((version, details)) => {
            let plain_header = details
                .get("plain_sqlite_header_present")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let count_ok = details.get("rows_written").and_then(|v| v.as_i64()) == Some(2);
            let pass = !version.trim().is_empty() && !plain_header && count_ok;
            (
                CheckResult {
                    name: "cipher_version",
                    pass,
                    error: if pass {
                        None
                    } else {
                        Some("cipher_version/rows/header validation failed".to_string())
                    },
                    details,
                },
                Some(version),
            )
        }
        Err(e) => (
            CheckResult {
                name: "cipher_version",
                pass: false,
                error: Some(e),
                details: serde_json::json!({"db_file": "secrets.db"}),
            },
            None,
        ),
    }
}

fn check2(dir: &Path) -> CheckResult {
    let db_path = dir.join("secrets.db");
    let result = (|| -> Result<serde_json::Value, String> {
        let ro = open_ro(&db_path).map_err(|e| format!("read-only open failed: {e}"))?;
        ro.execute_batch(&format!("PRAGMA key = '{WRONG_KEY}';"))
            .map_err(|e| format!("PRAGMA key (wrong) failed: {e}"))?;
        let wrong_err = match ro.query_row("SELECT count(*) FROM sqlite_master;", [], |r| {
            r.get::<_, i64>(0)
        }) {
            Ok(v) => {
                return Err(format!(
                    "wrong key unexpectedly succeeded, sqlite_master count={v}"
                ));
            }
            Err(e) => e.to_string(),
        };
        drop(ro);

        let ro_ok = open_ro(&db_path).map_err(|e| format!("read-only open (correct) failed: {e}"))?;
        ro_ok
            .execute_batch(&format!("PRAGMA key = '{CORRECT_KEY}';"))
            .map_err(|e| format!("PRAGMA key (correct) failed: {e}"))?;
        let count: i64 = ro_ok
            .query_row("SELECT count(*) FROM secrets;", [], |r| r.get(0))
            .map_err(|e| format!("correct-key count failed: {e}"))?;
        let mut stmt = ro_ok
            .prepare("SELECT id, msg FROM secrets ORDER BY id;")
            .map_err(|e| format!("prepare rows failed: {e}"))?;
        let rows: Vec<(i64, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| format!("query rows failed: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("row decode failed: {e}"))?;
        let rows_ok = count == 2
            && rows == vec![(1, "alpha".to_string()), (2, "beta".to_string())];
        if !rows_ok {
            return Err(format!(
                "correct-key reopen mismatch: count={count}, rows={rows:?}"
            ));
        }
        Ok(serde_json::json!({
            "wrong_key_error": wrong_err,
            "wrong_key_rejected": true,
            "correct_key_reopen_count": count,
            "correct_key_rows": rows,
            "read_only_open": true,
        }))
    })();

    match result {
        Ok(details) => CheckResult {
            name: "wrong_key_rejected",
            pass: true,
            error: None,
            details,
        },
        Err(e) => CheckResult {
            name: "wrong_key_rejected",
            pass: false,
            error: Some(e),
            details: serde_json::json!({"db_file": "secrets.db"}),
        },
    }
}

fn apply_custom_params(conn: &Connection) -> Result<(), String> {
    // SQLCipher raw-key syntax requires the x'...' form to be quoted as a
    // string literal in PRAGMA key = "x'...'".
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{RAW_HEX_KEY}'\";\n\
         PRAGMA cipher_compatibility = 3;\n\
         PRAGMA kdf_iter = 64000;\n\
         PRAGMA cipher_page_size = 1024;"
    ))
    .map_err(|e| format!("apply custom pragmas failed: {e}"))
}

fn check3(dir: &Path) -> CheckResult {
    let db_path = dir.join("custom_params.db");
    let result = (|| -> Result<serde_json::Value, String> {
        let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        apply_custom_params(&conn)?;
        conn.execute_batch(
            "CREATE TABLE items(id INT, val TEXT);\n\
             INSERT INTO items(id, val) VALUES (7, 'raw-hex-key-row');",
        )
        .map_err(|e| format!("custom-param write failed: {e}"))?;
        let written: (i64, String) = conn
            .query_row("SELECT id, val FROM items;", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| format!("custom-param post-write read failed: {e}"))?;
        if written != (7, "raw-hex-key-row".to_string()) {
            return Err(format!("post-write row mismatch: {written:?}"));
        }
        drop(conn);

        let ro = open_ro(&db_path).map_err(|e| format!("custom-param read-only open failed: {e}"))?;
        apply_custom_params(&ro)?;
        let row: (i64, String) = ro
            .query_row("SELECT id, val FROM items;", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| format!("custom-param read-only read failed: {e}"))?;
        let exact_match = row == (7, "raw-hex-key-row".to_string());
        if !exact_match {
            return Err(format!("custom-param reopen mismatch: {row:?}"));
        }
        let header = std::fs::read(&db_path)
            .map_err(|e| format!("read custom db file failed: {e}"))?;
        Ok(serde_json::json!({
            "db_file": "custom_params.db",
            "raw_hex_key_bytes": RAW_HEX_KEY.len() / 2,
            "key_pragma": format!("PRAGMA key = \"x'{RAW_HEX_KEY}'\";"),
            "pragmas": {
                "cipher_compatibility": 3,
                "kdf_iter": 64000,
                "cipher_page_size": 1024
            },
            "written_row": {"id": 7, "val": "raw-hex-key-row"},
            "reopened_row": {"id": row.0, "val": row.1},
            "exact_match": exact_match,
            "plain_sqlite_header_present": header.starts_with(b"SQLite format 3\0"),
            "read_only_open": true,
        }))
    })();

    match result {
        Ok(details) => CheckResult {
            name: "custom_params_raw_hex_key",
            pass: true,
            error: None,
            details,
        },
        Err(e) => CheckResult {
            name: "custom_params_raw_hex_key",
            pass: false,
            error: Some(e),
            details: serde_json::json!({"db_file": "custom_params.db"}),
        },
    }
}

fn main() {
    let dir = match tempfile::TempDir::new() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("failed to create temp dir: {e}");
            std::process::exit(2);
        }
    };

    let (check1_result, cipher_version) = check1(dir.path());
    let check2_result = check2(dir.path());
    let check3_result = check3(dir.path());

    let checks = vec![check1_result, check2_result, check3_result];
    let all_passed = checks.iter().all(|c| c.pass);
    let report = Report {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        cipher_version,
        all_passed,
        checks,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("serialize report")
    );
    if !all_passed {
        std::process::exit(1);
    }
}
