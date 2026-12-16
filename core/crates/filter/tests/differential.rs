//! Differential tests driven by `tests/dsl_cases.json`.
//!
//! Verifies all 59 DSL cases: valid parses, syntax/validation diagnostics,
//! strict type-mismatch counters, and exact equivalence between streaming
//! evaluation and real SQLite pushdown.

use std::collections::HashMap;
use std::path::PathBuf;

use forensic_db_service::{
    CellValue, DatasetId, DatasetSchema, FieldSchema, FieldSemantic, RowData, SourceId,
};
use forensic_db_filter::{
    compile_sqlite_where, eval_row, parse_filter, register_filter_udfs, validate_ast,
    validate_filter, SqlParam, DEFAULT_TZ_OFFSET_SECS,
};
use rusqlite::types::Value as SqliteValue;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::Value as JsonValue;

#[derive(Debug, Deserialize)]
struct CasesFile {
    datasets: HashMap<String, DatasetJson>,
    valid_parse: Vec<ValidParseCase>,
    syntax_errors: Vec<SyntaxErrorCase>,
    type_mismatch: Vec<EvalCase>,
    differential_eval: Vec<EvalCase>,
}

#[derive(Debug, Deserialize)]
struct DatasetJson {
    fields: Vec<FieldJson>,
    rows: Vec<RowJson>,
}

#[derive(Debug, Deserialize)]
struct FieldJson {
    name: String,
    declared_type: String,
    storage_affinity: String,
    semantic: Option<SemanticJson>,
    pushdown: bool,
}

#[derive(Debug, Deserialize)]
struct SemanticJson {
    kind: String,
    epoch: Option<String>,
    translatable: bool,
}

#[derive(Debug, Deserialize)]
struct RowJson {
    rowid: i64,
    values: serde_json::Map<String, JsonValue>,
}

#[derive(Debug, Deserialize)]
struct ValidParseCase {
    id: String,
    expr: String,
}

#[derive(Debug, Deserialize)]
struct SyntaxErrorCase {
    id: String,
    expr: String,
    expected_kind: String,
    span_start: usize,
    span_end: usize,
}

#[derive(Debug, Deserialize)]
struct EvalCase {
    id: String,
    dataset: String,
    expr: String,
    expected_row_ids: Vec<i64>,
    expected_type_mismatch_count: Option<u64>,
    pushdown_expected: bool,
}

struct DatasetCtx {
    schema: DatasetSchema,
    rows: Vec<RowData>,
}

fn cases_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("tests")
        .join("dsl_cases.json")
}

fn load_cases() -> CasesFile {
    let path = cases_path();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_str(&text).expect("valid dsl_cases.json")
}

fn json_cell(value: Option<&JsonValue>) -> CellValue {
    match value {
        None | Some(JsonValue::Null) => CellValue::Null,
        Some(JsonValue::String(s)) => CellValue::Text(s.clone()),
        Some(JsonValue::Number(n)) => {
            if let Some(int) = n.as_i64() {
                CellValue::Int(int)
            } else if let Some(float) = n.as_f64() {
                CellValue::Float(float)
            } else {
                CellValue::Null
            }
        }
        Some(JsonValue::Bool(b)) => CellValue::Text(b.to_string()),
        Some(JsonValue::Array(_)) | Some(JsonValue::Object(_)) => CellValue::Null,
    }
}

fn build_dataset(name: &str, raw: &DatasetJson) -> DatasetCtx {
    let fields: Vec<FieldSchema> = raw
        .fields
        .iter()
        .map(|field| FieldSchema {
            name: field.name.clone(),
            declared_type: field.declared_type.clone(),
            storage_affinity: field.storage_affinity.clone(),
            semantic: field.semantic.as_ref().map(|sem| FieldSemantic {
                kind: sem.kind.clone(),
                epoch: sem.epoch.clone(),
                translatable: sem.translatable,
            }),
            pushdown: field.pushdown,
        })
        .collect();
    let schema = DatasetSchema {
        source_id: SourceId::new("test-source"),
        dataset_id: DatasetId::new(name),
        fields,
        rowid_column: None,
        primary_key: Vec::new(),
    };
    let rows = raw
        .rows
        .iter()
        .map(|row| RowData {
            rowid: Some(row.rowid),
            values: schema
                .fields
                .iter()
                .map(|field| json_cell(row.values.get(&field.name)))
                .collect(),
        })
        .collect();
    DatasetCtx { schema, rows }
}

fn build_datasets(cases: &CasesFile) -> HashMap<String, DatasetCtx> {
    cases
        .datasets
        .iter()
        .map(|(name, raw)| (name.clone(), build_dataset(name, raw)))
        .collect()
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn cell_to_sqlite(cell: &CellValue) -> SqliteValue {
    match cell {
        CellValue::Null => SqliteValue::Null,
        CellValue::Int(v) => SqliteValue::Integer(*v),
        CellValue::Float(v) => SqliteValue::Real(*v),
        CellValue::Text(v) => SqliteValue::Text(v.clone()),
        CellValue::BlobRef { preview_hex, .. } => SqliteValue::Text(preview_hex.clone()),
    }
}

fn build_sqlite(ctx: &DatasetCtx) -> Connection {
    let conn = Connection::open_in_memory().expect("open in-memory sqlite");
    register_filter_udfs(&conn).expect("register filter UDFs");
    // No declared type keeps SQLite BLOB affinity so inserted values retain
    // their exact storage class, mirroring RowData's CellValue contract.
    let columns = ctx
        .schema
        .fields
        .iter()
        .map(|f| quote_ident(&f.name))
        .collect::<Vec<_>>()
        .join(", ");
    conn.execute_batch(&format!("CREATE TABLE \"data\" ({columns})"))
        .expect("create table");
    let placeholders = (0..=ctx.schema.fields.len())
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let insert_sql = format!("INSERT INTO \"data\" (rowid, {columns}) VALUES ({placeholders})");
    for row in &ctx.rows {
        let mut bind: Vec<SqliteValue> = Vec::with_capacity(row.values.len() + 1);
        bind.push(SqliteValue::Integer(row.rowid.unwrap_or(0)));
        bind.extend(row.values.iter().map(cell_to_sqlite));
        conn.execute(&insert_sql, rusqlite::params_from_iter(bind))
            .expect("insert row");
    }
    conn
}

fn query_ids(conn: &Connection, predicate_sql: &str, params: &[SqlParam]) -> Vec<i64> {
    let sql = format!("SELECT rowid FROM \"data\" WHERE {predicate_sql} ORDER BY rowid");
    let mut stmt = conn.prepare(&sql).expect("prepare query");
    let bound: Vec<SqliteValue> = params
        .iter()
        .map(|param| match param {
            SqlParam::Null => SqliteValue::Null,
            SqlParam::Int(v) => SqliteValue::Integer(*v),
            SqlParam::Float(v) => SqliteValue::Real(*v),
            SqlParam::Text(v) => SqliteValue::Text(v.clone()),
        })
        .collect();
    let rows = stmt
        .query_map(rusqlite::params_from_iter(bound.iter()), |row| {
            row.get::<_, i64>(0)
        })
        .expect("query rows");
    rows.map(|row| row.expect("rowid")).collect()
}

fn run_eval_case(case: &EvalCase, datasets: &HashMap<String, DatasetCtx>) {
    let ctx = datasets
        .get(&case.dataset)
        .unwrap_or_else(|| panic!("{}: unknown dataset {}", case.id, case.dataset));
    let (ast, validation) = validate_filter(&case.expr, &ctx.schema);
    assert!(
        validation.valid,
        "{}: expected valid filter, got {:?}",
        case.id, validation.diagnostics
    );
    let ast = ast.expect("validated AST");
    assert_eq!(
        validation.pushdown_supported, case.pushdown_expected,
        "{}: pushdown_supported mismatch for `{}`",
        case.id, case.expr
    );

    let mut streaming_ids = Vec::new();
    let mut mismatch_rows = 0u64;
    for row in &ctx.rows {
        let outcome = eval_row(&ast, row, &ctx.schema, DEFAULT_TZ_OFFSET_SECS);
        if outcome.matched {
            streaming_ids.push(row.rowid.unwrap_or(0));
        }
        mismatch_rows += outcome.type_mismatches;
    }
    let expected_mismatches = case.expected_type_mismatch_count.unwrap_or(0);
    assert_eq!(
        streaming_ids, case.expected_row_ids,
        "{}: streaming row IDs",
        case.id
    );
    assert_eq!(
        mismatch_rows, expected_mismatches,
        "{}: streaming type mismatch count",
        case.id
    );

    let compiled = compile_sqlite_where(&ast, &ctx.schema, DEFAULT_TZ_OFFSET_SECS);
    if case.pushdown_expected {
        let compiled = compiled
            .unwrap_or_else(|| panic!("{}: expected pushdown for `{}`", case.id, case.expr));
        let conn = build_sqlite(ctx);
        let sqlite_ids = query_ids(&conn, &compiled.sql, &compiled.params);
        assert_eq!(
            sqlite_ids, streaming_ids,
            "{}: SQLite pushdown vs streaming IDs",
            case.id
        );
        assert_eq!(
            sqlite_ids, case.expected_row_ids,
            "{}: SQLite pushdown vs expected IDs",
            case.id
        );
        let sqlite_mismatch_ids =
            query_ids(&conn, &compiled.mismatch_sql, &compiled.mismatch_params);
        assert_eq!(
            sqlite_mismatch_ids.len() as u64,
            mismatch_rows,
            "{}: SQLite pushdown vs streaming mismatch count",
            case.id
        );
    } else {
        assert!(
            compiled.is_none(),
            "{}: expected non-pushdown for `{}`",
            case.id,
            case.expr
        );
    }
}

#[test]
fn dsl_valid_parse_cases() {
    let cases = load_cases();
    assert_eq!(cases.valid_parse.len(), 19, "valid_parse case count");
    for case in &cases.valid_parse {
        let parsed = parse_filter(&case.expr);
        assert!(
            parsed.is_ok(),
            "{}: expected parse success for `{}`, got {:?}",
            case.id,
            case.expr,
            parsed.err()
        );
    }
}

#[test]
fn dsl_syntax_error_cases() {
    let cases = load_cases();
    assert_eq!(cases.syntax_errors.len(), 11, "syntax_errors case count");
    let datasets = build_datasets(&cases);
    let schema = &datasets
        .get("messages")
        .expect("messages dataset")
        .schema;

    for case in &cases.syntax_errors {
        let diagnostic = match parse_filter(&case.expr) {
            Err(diag) => diag,
            Ok(ast) => {
                let diagnostics = validate_ast(&ast, schema);
                diagnostics
                    .iter()
                    .find(|diag| diag.kind.as_str() == case.expected_kind)
                    .cloned()
                    .unwrap_or_else(|| {
                        panic!(
                            "{}: expected diagnostic kind '{}' for `{}` but got {:?}",
                            case.id, case.expected_kind, case.expr, diagnostics
                        )
                    })
            }
        };
        assert_eq!(
            diagnostic.kind.as_str(),
            case.expected_kind,
            "{}: diagnostic kind for `{}`",
            case.id,
            case.expr
        );
        assert_eq!(
            diagnostic.span.start, case.span_start,
            "{}: span_start for `{}`",
            case.id, case.expr
        );
        assert_eq!(
            diagnostic.span.end, case.span_end,
            "{}: span_end for `{}`",
            case.id, case.expr
        );
    }
}

#[test]
fn dsl_type_mismatch_cases() {
    let cases = load_cases();
    assert_eq!(cases.type_mismatch.len(), 6, "type_mismatch case count");
    let datasets = build_datasets(&cases);
    for case in &cases.type_mismatch {
        run_eval_case(case, &datasets);
    }
}

#[test]
fn dsl_differential_zero_diff() {
    let cases = load_cases();
    assert_eq!(
        cases.differential_eval.len(),
        23,
        "differential_eval case count"
    );
    assert_eq!(
        cases.valid_parse.len()
            + cases.syntax_errors.len()
            + cases.type_mismatch.len()
            + cases.differential_eval.len(),
        59,
        "total DSL case count"
    );
    let datasets = build_datasets(&cases);
    for case in &cases.differential_eval {
        run_eval_case(case, &datasets);
    }
}
