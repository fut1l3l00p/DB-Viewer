use std::error::Error;
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

type AnyResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Clone, Serialize)]
pub struct TimingSummary {
    pub warmup_ms: f64,
    pub warm_runs_ms: Vec<f64>,
    pub warm_avg_ms: f64,
    pub warm_min_ms: f64,
    pub warm_max_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct CountResult {
    pub cold_ms: f64,
    pub cold_row_count: i64,
    pub warmup_ms: f64,
    pub warm_runs_ms: Vec<f64>,
    pub warm_avg_ms: f64,
    pub warm_min_ms: f64,
    pub warm_max_ms: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PageInfo {
    pub rows_returned: usize,
    pub first_id: Option<i64>,
    pub last_id: Option<i64>,
    pub first_key: Option<String>,
    pub last_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OffsetBench {
    pub offset: u64,
    pub limit: u64,
    pub rows_returned: usize,
    pub first_id: Option<i64>,
    pub last_id: Option<i64>,
    pub warmup_ms: f64,
    pub warm_runs_ms: Vec<f64>,
    pub warm_avg_ms: f64,
    pub warm_min_ms: f64,
    pub warm_max_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct KeysetPkBench {
    pub anchor_id: u64,
    pub limit: u64,
    pub rows_returned: usize,
    pub first_id: Option<i64>,
    pub last_id: Option<i64>,
    pub warmup_ms: f64,
    pub warm_runs_ms: Vec<f64>,
    pub warm_avg_ms: f64,
    pub warm_min_ms: f64,
    pub warm_max_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct KeysetCompositeBench {
    pub depth: u64,
    pub anchor_ts_ms: i64,
    pub anchor_id: i64,
    pub limit: u64,
    pub rows_returned: usize,
    pub first_id: Option<i64>,
    pub last_id: Option<i64>,
    pub warmup_ms: f64,
    pub warm_runs_ms: Vec<f64>,
    pub warm_avg_ms: f64,
    pub warm_min_ms: f64,
    pub warm_max_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct KvKeysetBench {
    pub position: String,
    pub anchor_key: String,
    pub limit: u64,
    pub rows_returned: usize,
    pub first_key: Option<String>,
    pub last_key: Option<String>,
    pub warmup_ms: f64,
    pub warm_runs_ms: Vec<f64>,
    pub warm_avg_ms: f64,
    pub warm_min_ms: f64,
    pub warm_max_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct HardeningApplied {
    pub query_only: bool,
    pub trusted_schema: bool,
    pub defensive: bool,
    pub read_only_authorizer: bool,
}

#[derive(Debug, Serialize)]
pub struct Spike4Results {
    pub build_profile: String,
    pub hardening: HardeningApplied,
    pub count_star: CountResult,
    pub offset_pagination: Vec<OffsetBench>,
    pub keyset_pk_pagination: Vec<KeysetPkBench>,
    pub keyset_composite_index_pagination: Vec<KeysetCompositeBench>,
    pub kv_without_rowid_keyset_pagination: Vec<KvKeysetBench>,
}

fn duration_ms(d: Duration) -> f64 {
    ((d.as_secs_f64() * 1000.0) * 1_000_000.0).round() / 1_000_000.0
}

fn stats(warmup_ms: f64, warm_runs_ms: Vec<f64>) -> TimingSummary {
    let avg = warm_runs_ms.iter().sum::<f64>() / warm_runs_ms.len() as f64;
    let min = warm_runs_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max = warm_runs_ms
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    TimingSummary {
        warmup_ms,
        warm_runs_ms,
        warm_avg_ms: avg,
        warm_min_ms: min,
        warm_max_ms: max,
    }
}

fn bench<T, F>(mut run: F) -> rusqlite::Result<(T, TimingSummary)>
where
    F: FnMut() -> rusqlite::Result<T>,
{
    let warmup_start = Instant::now();
    let _ = run()?;
    let warmup_ms = duration_ms(warmup_start.elapsed());

    let mut runs = Vec::with_capacity(3);
    let mut last_value = None;
    for _ in 0..3 {
        let start = Instant::now();
        let value = run()?;
        runs.push(duration_ms(start.elapsed()));
        last_value = Some(value);
    }
    let summary = stats(warmup_ms, runs);
    let value = last_value.ok_or(rusqlite::Error::InvalidQuery)?;
    Ok((value, summary))
}

fn fetch_messages_page<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> rusqlite::Result<PageInfo> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut info = PageInfo::default();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let _sender: String = row.get(1)?;
        let _body: String = row.get(2)?;
        let _ts_ms: i64 = row.get(3)?;
        if info.first_id.is_none() {
            info.first_id = Some(id);
        }
        info.last_id = Some(id);
        info.rows_returned += 1;
    }
    Ok(info)
}

fn fetch_kv_page(conn: &Connection, sql: &str, anchor: &str) -> rusqlite::Result<PageInfo> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(rusqlite::params![anchor])?;
    let mut info = PageInfo::default();
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let _value: String = row.get(1)?;
        if info.first_key.is_none() {
            info.first_key = Some(key.clone());
        }
        info.last_key = Some(key);
        info.rows_returned += 1;
    }
    Ok(info)
}

fn install_read_only_authorizer(conn: &mut Connection) {
    let _ = conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Read { .. }
        | AuthAction::Select
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma {
            pragma_name:
                "table_info"
                | "table_xinfo"
                | "index_list"
                | "index_info"
                | "index_xinfo"
                | "database_list"
                | "compile_options"
                | "journal_mode"
                | "page_count"
                | "page_size"
                | "encoding"
                | "schema_version"
                | "user_version"
                | "application_id"
                | "freelist_count"
                | "foreign_key_list"
                | "foreign_key_check"
                | "integrity_check"
                | "quick_check",
            pragma_value: None,
        } => Authorization::Allow,
        _ => Authorization::Deny,
    }));
}

fn open_hardened_readonly(path: &Path) -> AnyResult<(Connection, HardeningApplied)> {
    let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;

    let query_only = conn.execute_batch("PRAGMA query_only = ON;").is_ok();
    let trusted_schema = conn.execute_batch("PRAGMA trusted_schema = OFF;").is_ok();
    let defensive = conn
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .unwrap_or(false);
    install_read_only_authorizer(&mut conn);

    Ok((
        conn,
        HardeningApplied {
            query_only,
            trusted_schema,
            defensive,
            read_only_authorizer: true,
        },
    ))
}

pub fn run(fixture_dir: &Path) -> AnyResult<Spike4Results> {
    let db_path = fixture_dir.join("perf_1m.db");
    if !db_path.is_file() {
        return Err(format!("missing fixture file: {}", db_path.display()).into());
    }
    let (conn, hardening) = open_hardened_readonly(&db_path)?;

    // Cold first run for COUNT(*): first query issued on this fresh connection
    // after connection-level hardening.
    let count_sql = "SELECT COUNT(*) FROM messages";
    let cold_start = Instant::now();
    let cold_row_count = conn.query_row(count_sql, [], |row| row.get::<_, i64>(0))?;
    let cold_ms = duration_ms(cold_start.elapsed());

    let (count_warm_rows, count_timing) =
        bench(|| conn.query_row(count_sql, [], |row| row.get::<_, i64>(0)))?;
    let count_star = CountResult {
        cold_ms,
        cold_row_count,
        warmup_ms: count_timing.warmup_ms,
        warm_runs_ms: count_timing.warm_runs_ms,
        warm_avg_ms: count_timing.warm_avg_ms,
        warm_min_ms: count_timing.warm_min_ms,
        warm_max_ms: count_timing.warm_max_ms,
    };
    if count_warm_rows != cold_row_count {
        return Err("COUNT(*) changed between cold and warm runs".into());
    }

    let offset_sql =
        "SELECT id, sender, body, ts_ms FROM messages ORDER BY id ASC LIMIT 100 OFFSET ?1";
    let mut offset_pagination = Vec::new();
    for offset in [0u64, 10_000, 100_000, 500_000, 999_900] {
        let (info, timing) =
            bench(|| fetch_messages_page(&conn, offset_sql, rusqlite::params![offset as i64]))?;
        offset_pagination.push(OffsetBench {
            offset,
            limit: 100,
            rows_returned: info.rows_returned,
            first_id: info.first_id,
            last_id: info.last_id,
            warmup_ms: timing.warmup_ms,
            warm_runs_ms: timing.warm_runs_ms,
            warm_avg_ms: timing.warm_avg_ms,
            warm_min_ms: timing.warm_min_ms,
            warm_max_ms: timing.warm_max_ms,
        });
    }

    let keyset_pk_sql =
        "SELECT id, sender, body, ts_ms FROM messages WHERE id > ?1 ORDER BY id ASC LIMIT 100";
    let mut keyset_pk_pagination = Vec::new();
    for anchor_id in [0u64, 10_000, 100_000, 500_000, 999_900] {
        let (info, timing) = bench(|| {
            fetch_messages_page(&conn, keyset_pk_sql, rusqlite::params![anchor_id as i64])
        })?;
        keyset_pk_pagination.push(KeysetPkBench {
            anchor_id,
            limit: 100,
            rows_returned: info.rows_returned,
            first_id: info.first_id,
            last_id: info.last_id,
            warmup_ms: timing.warmup_ms,
            warm_runs_ms: timing.warm_runs_ms,
            warm_avg_ms: timing.warm_avg_ms,
            warm_min_ms: timing.warm_min_ms,
            warm_max_ms: timing.warm_max_ms,
        });
    }

    let composite_sql = "SELECT id, sender, body, ts_ms FROM messages WHERE (ts_ms, id) > (?1, ?2) ORDER BY ts_ms ASC, id ASC LIMIT 100";
    let anchor_sql = "SELECT ts_ms, id FROM messages ORDER BY ts_ms ASC, id ASC LIMIT 1 OFFSET ?1";
    let mut keyset_composite_index_pagination = Vec::new();
    for depth in [0u64, 500_000, 999_900] {
        let (anchor_ts_ms, anchor_id): (i64, i64) =
            conn.query_row(anchor_sql, rusqlite::params![depth as i64], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        let (info, timing) = bench(|| {
            fetch_messages_page(
                &conn,
                composite_sql,
                rusqlite::params![anchor_ts_ms, anchor_id],
            )
        })?;
        keyset_composite_index_pagination.push(KeysetCompositeBench {
            depth,
            anchor_ts_ms,
            anchor_id,
            limit: 100,
            rows_returned: info.rows_returned,
            first_id: info.first_id,
            last_id: info.last_id,
            warmup_ms: timing.warmup_ms,
            warm_runs_ms: timing.warm_runs_ms,
            warm_avg_ms: timing.warm_avg_ms,
            warm_min_ms: timing.warm_min_ms,
            warm_max_ms: timing.warm_max_ms,
        });
    }

    let kv_sql = "SELECT k, v FROM kv_store WHERE k > ?1 ORDER BY k ASC LIMIT 100";
    let midpoint_key: String = conn.query_row(
        "SELECT k FROM kv_store ORDER BY k ASC LIMIT 1 OFFSET 500",
        [],
        |row| row.get(0),
    )?;
    let kv_positions = [
        ("start".to_string(), String::new()),
        ("middle".to_string(), midpoint_key),
    ];
    let mut kv_without_rowid_keyset_pagination = Vec::new();
    for (position, anchor_key) in kv_positions {
        let (info, timing) = bench(|| fetch_kv_page(&conn, kv_sql, &anchor_key))?;
        kv_without_rowid_keyset_pagination.push(KvKeysetBench {
            position,
            anchor_key,
            limit: 100,
            rows_returned: info.rows_returned,
            first_key: info.first_key,
            last_key: info.last_key,
            warmup_ms: timing.warmup_ms,
            warm_runs_ms: timing.warm_runs_ms,
            warm_avg_ms: timing.warm_avg_ms,
            warm_min_ms: timing.warm_min_ms,
            warm_max_ms: timing.warm_max_ms,
        });
    }

    let build_profile = if cfg!(debug_assertions) {
        "debug".to_string()
    } else {
        "release".to_string()
    };

    Ok(Spike4Results {
        build_profile,
        hardening,
        count_star,
        offset_pagination,
        keyset_pk_pagination,
        keyset_composite_index_pagination,
        kv_without_rowid_keyset_pagination,
    })
}
