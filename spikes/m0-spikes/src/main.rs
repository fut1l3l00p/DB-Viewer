mod spike1;
mod spike4;

use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use serde::Serialize;

type AnyResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Serialize)]
struct CombinedResults {
    fixture_dir_arg: String,
    spike1: spike1::Spike1Results,
    spike4: spike4::Spike4Results,
}

fn parse_args() -> AnyResult<(PathBuf, PathBuf)> {
    let mut fixtures = PathBuf::from("_work/m0_fixtures");
    let mut out = PathBuf::from("_work/spike1_4_results.json");

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--fixtures" => {
                let value = args
                    .next()
                    .ok_or("--fixtures requires a directory path argument")?;
                fixtures = PathBuf::from(value);
            }
            "--out" => {
                let value = args.next().ok_or("--out requires a file path argument")?;
                out = PathBuf::from(value);
            }
            "-h" | "--help" => {
                println!(
                    "Usage: m0-spikes [--fixtures <dir>] [--out <json file>]\n\
                     Defaults: --fixtures _work/m0_fixtures --out _work/spike1_4_results.json"
                );
                std::process::exit(0);
            }
            other => {
                return Err(format!("unknown argument: {other}").into());
            }
        }
    }
    Ok((fixtures, out))
}

fn print_summary(results: &CombinedResults) {
    println!("=== Spike 1: SQLite read-only / WAL / immutable / hardening ===");
    let s1 = &results.spike1;
    for case in [
        &s1.case_a_ro_full_group,
        &s1.case_b_ro_db_and_wal_no_shm,
        &s1.case_c_ro_main_only,
        &s1.case_d_uri_immutable_with_wal,
    ] {
        println!(
            "[{}] open_ok={} query_ok={} rows={:?} new_files={:?} changed_files={:?}",
            case.case,
            case.open_ok,
            case.query_ok,
            case.row_count,
            case.new_files,
            case.changed_files
        );
        if let Some(err) = &case.open_error {
            println!("  open_error: {}", err);
        }
        if let Some(err) = &case.query_error {
            println!("  query_error: {}", err);
        }
    }
    let e = &s1.case_e_hardening;
    println!(
        "[hardening] query_only={:?} create_table_failed={} trusted_schema={:?} defensive_set={:?} defensive_cfg={:?}",
        e.query_only_value,
        e.create_table_failed,
        e.trusted_schema_value,
        e.defensive_set_result,
        e.defensive_config_value
    );
    println!(
        "  load_extension_blocked={} error={:?}",
        e.load_extension_blocked, e.load_extension_error
    );
    println!(
        "  authorizer_select_ok={} rows={:?} attach_rejected={} attach_error={:?}",
        e.authorizer_select_ok,
        e.authorizer_select_count,
        e.authorizer_attach_rejected,
        e.authorizer_attach_error
    );
    println!(
        "  progress_handler: aborted={} elapsed_ms={} error={:?}",
        e.cancellation_progress_handler.aborted,
        e.cancellation_progress_handler.elapsed_ms,
        e.cancellation_progress_handler.error
    );
    println!(
        "  interrupt_handle: error={:?} interrupt_to_error_ms={:?} query_elapsed_ms={}",
        e.cancellation_interrupt_handle.error,
        e.cancellation_interrupt_handle
            .interrupt_to_error_latency_ms,
        e.cancellation_interrupt_handle.query_elapsed_ms
    );

    println!();
    println!(
        "=== Spike 4: 1M-row pagination benchmark ({} build) ===",
        results.spike4.build_profile
    );
    let s4 = &results.spike4;
    println!(
        "COUNT(*) cold_ms={} warm_avg_ms={} runs_ms={:?} rows={}",
        s4.count_star.cold_ms,
        s4.count_star.warm_avg_ms,
        s4.count_star.warm_runs_ms,
        s4.count_star.cold_row_count
    );
    for item in &s4.offset_pagination {
        println!(
            "OFFSET offset={} rows={} first_id={:?} last_id={:?} warm_avg_ms={} runs_ms={:?}",
            item.offset,
            item.rows_returned,
            item.first_id,
            item.last_id,
            item.warm_avg_ms,
            item.warm_runs_ms
        );
    }
    for item in &s4.keyset_pk_pagination {
        println!(
            "KEYSET PK anchor={} rows={} first_id={:?} last_id={:?} warm_avg_ms={} runs_ms={:?}",
            item.anchor_id,
            item.rows_returned,
            item.first_id,
            item.last_id,
            item.warm_avg_ms,
            item.warm_runs_ms
        );
    }
    for item in &s4.keyset_composite_index_pagination {
        println!(
            "KEYSET COMPOSITE depth={} anchor=({},{}) rows={} warm_avg_ms={} runs_ms={:?}",
            item.depth,
            item.anchor_ts_ms,
            item.anchor_id,
            item.rows_returned,
            item.warm_avg_ms,
            item.warm_runs_ms
        );
    }
    for item in &s4.kv_without_rowid_keyset_pagination {
        println!(
            "KV WITHOUT ROWID position={} anchor={:?} rows={} first={:?} last={:?} warm_avg_ms={} runs_ms={:?}",
            item.position,
            item.anchor_key,
            item.rows_returned,
            item.first_key,
            item.last_key,
            item.warm_avg_ms,
            item.warm_runs_ms
        );
    }
}

fn run() -> AnyResult<()> {
    let (fixture_dir, out_path) = parse_args()?;
    if !fixture_dir.is_dir() {
        return Err(format!("fixture directory not found: {}", fixture_dir.display()).into());
    }

    let spike1 = spike1::run(&fixture_dir)?;
    let spike4 = spike4::run(&fixture_dir)?;
    let combined = CombinedResults {
        fixture_dir_arg: fixture_dir.to_string_lossy().replace('\\', "/"),
        spike1,
        spike4,
    };

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(&combined)?;
    fs::write(&out_path, json)?;

    print_summary(&combined);
    println!();
    println!("Wrote JSON results to {}", out_path.display());
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("m0-spikes failed: {err}");
        std::process::exit(1);
    }
}
