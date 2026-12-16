//! Parameterized SQLite `WHERE` compilation with strict `typeof()` guards.

use forensic_db_service::DatasetSchema;
use rusqlite::types::{ToSql, ToSqlOutput, Value as SqliteValue};

use crate::ast::{CompOp, Expr, Literal};
use crate::schema_util::{
    field_affinity_compatible, field_is_pushdown, field_schema, field_timestamp_epoch,
    LiteralKind,
};
use crate::timestamp::utc_nanos_to_native;

pub use crate::sqlite::register_filter_udfs;

/// A bound SQLite parameter value.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlParam {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
}

impl ToSql for SqlParam {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self {
            SqlParam::Null => ToSqlOutput::Owned(SqliteValue::Null),
            SqlParam::Int(v) => ToSqlOutput::Owned(SqliteValue::Integer(*v)),
            SqlParam::Float(v) => ToSqlOutput::Owned(SqliteValue::Real(*v)),
            SqlParam::Text(v) => ToSqlOutput::Owned(SqliteValue::Text(v.clone())),
        })
    }
}

/// Compiled parameterized `WHERE` predicate plus a separate row-mismatch
/// predicate used to verify exact mismatch counts.
#[derive(Debug, Clone)]
pub struct CompiledWhere {
    pub sql: String,
    pub params: Vec<SqlParam>,
    pub mismatch_sql: String,
    pub mismatch_params: Vec<SqlParam>,
}

/// Compile a fully pushdownable expression to parameterized SQLite SQL.
pub fn compile_sqlite_where(
    expr: &Expr,
    schema: &DatasetSchema,
    tz_offset_secs: i32,
) -> Option<CompiledWhere> {
    let mut compiler = Compiler {
        schema,
        tz_offset_secs,
        params: Vec::new(),
        mismatches: Vec::new(),
    };
    let sql = compiler.compile_expr(expr)?;
    let mismatch_sql = if compiler.mismatches.is_empty() {
        "0".to_string()
    } else {
        compiler
            .mismatches
            .iter()
            .map(|term| format!("({term})"))
            .collect::<Vec<_>>()
            .join(" OR ")
    };
    Some(CompiledWhere {
        sql,
        params: compiler.params,
        mismatch_sql,
        mismatch_params: Vec::new(),
    })
}

struct Compiler<'a> {
    schema: &'a DatasetSchema,
    tz_offset_secs: i32,
    params: Vec<SqlParam>,
    mismatches: Vec<String>,
}

impl<'a> Compiler<'a> {
    fn compile_expr(&mut self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::And { left, right, .. } => {
                let left_sql = self.compile_expr(left)?;
                let right_sql = self.compile_expr(right)?;
                Some(format!("(({left_sql}) AND ({right_sql}))"))
            }
            Expr::Or { left, right, .. } => {
                let left_sql = self.compile_expr(left)?;
                let right_sql = self.compile_expr(right)?;
                Some(format!("(({left_sql}) OR ({right_sql}))"))
            }
            Expr::Not { expr, .. } => {
                let inner = self.compile_expr(expr)?;
                Some(format!("(NOT ({inner}))"))
            }
            Expr::Comparison {
                left, op, right, ..
            } => self.compile_comparison(left, *op, right),
            Expr::InSet { expr, values, .. } => self.compile_in_set(expr, values),
            Expr::IsNull { expr, negated, .. } => self.compile_is_null(expr, *negated),
            Expr::Literal(_) | Expr::Field { .. } | Expr::Function { .. } => None,
        }
    }

    fn timestamp_operand_field(
        &self,
        expr: &Expr,
    ) -> Option<(String, crate::timestamp::TimestampEpoch)> {
        let field_name = match expr {
            Expr::Field { name, .. } => name,
            Expr::Function { name, args, .. } if name == "ts" => match args.as_slice() {
                [Expr::Field { name, .. }] => name,
                _ => return None,
            },
            _ => return None,
        };
        if !field_is_pushdown(self.schema, field_name) {
            return None;
        }
        let epoch = field_timestamp_epoch(self.schema, field_name)?;
        Some((field_name.clone(), epoch))
    }

    fn compile_comparison(&mut self, left: &Expr, op: CompOp, right: &Expr) -> Option<String> {
        if op.is_text_op() {
            return self.compile_text_op(left, op, right);
        }

        let left_ts_literal = matches!(left, Expr::Literal(Literal::Timestamp { .. }));
        let right_ts_literal = matches!(right, Expr::Literal(Literal::Timestamp { .. }));
        let left_ts_function = matches!(left, Expr::Function { name, .. } if name == "ts");
        let right_ts_function = matches!(right, Expr::Function { name, .. } if name == "ts");

        if left_ts_literal || right_ts_literal || left_ts_function || right_ts_function {
            let (field_expr, literal, effective_op) = match (left, right) {
                (operand, Expr::Literal(Literal::Timestamp { value, .. })) => {
                    (operand, value, op)
                }
                (Expr::Literal(Literal::Timestamp { value, .. }), operand) => {
                    (operand, value, op.flip())
                }
                _ => return None,
            };
            let (field_name, epoch) = self.timestamp_operand_field(field_expr)?;
            let utc_nanos = literal.resolve_utc_nanos(self.tz_offset_secs)?;
            let native = utc_nanos_to_native(utc_nanos, epoch)?;
            let sql_op = sql_comp_op(effective_op)?;
            let ident = quote_ident(&field_name);
            self.params.push(SqlParam::Int(native));
            self.mismatches.push(format!(
                "typeof({ident}) NOT IN ('null','integer','real')"
            ));
            return Some(format!(
                "((typeof({ident}) IN ('integer','real')) AND ({ident} {sql_op} ?))"
            ));
        }

        let (field_name, literal, effective_op) = match (left, right) {
            (Expr::Field { name, .. }, Expr::Literal(literal)) => (name, literal, op),
            (Expr::Literal(literal), Expr::Field { name, .. }) => (name, literal, op.flip()),
            _ => return None,
        };
        if !field_is_pushdown(self.schema, field_name) {
            return None;
        }
        let (type_name, param) = match literal {
            Literal::String { value, .. } => ("text", SqlParam::Text(value.clone())),
            Literal::Integer { value, .. } => ("integer", SqlParam::Int(*value)),
            Literal::Float { value, .. } => ("real", SqlParam::Float(*value)),
            Literal::Boolean { .. } | Literal::Timestamp { .. } => return None,
        };
        let sql_op = sql_comp_op(effective_op)?;
        let ident = quote_ident(field_name);
        self.params.push(param);
        self.mismatches
            .push(format!("typeof({ident}) NOT IN ('null','{type_name}')"));
        Some(format!(
            "((typeof({ident}) = '{type_name}') AND ({ident} {sql_op} ?))"
        ))
    }

    fn compile_text_op(&mut self, left: &Expr, op: CompOp, right: &Expr) -> Option<String> {
        let Expr::Field { name, .. } = left else {
            return None;
        };
        let Expr::Literal(Literal::String {
            value: pattern, ..
        }) = right
        else {
            return None;
        };
        if !field_is_pushdown(self.schema, name) {
            return None;
        }
        if op == CompOp::Matches && !crate::eval::regex_is_valid(pattern) {
            return None;
        }
        let ident = quote_ident(name);
        self.params.push(SqlParam::Text(pattern.clone()));
        self.mismatches
            .push(format!("typeof({ident}) NOT IN ('null','text')"));
        let condition = match op {
            CompOp::Contains => format!("instr({ident}, ?) > 0"),
            CompOp::IContains => format!("fdbv_icontains({ident}, ?) = 1"),
            CompOp::StartsWith => format!("fdbv_starts_with({ident}, ?) = 1"),
            CompOp::EndsWith => format!("fdbv_ends_with({ident}, ?) = 1"),
            CompOp::Matches => format!("fdbv_regex(?, {ident}) = 1"),
            _ => return None,
        };
        Some(format!(
            "((typeof({ident}) = 'text') AND ({condition}))"
        ))
    }

    fn compile_in_set(&mut self, expr: &Expr, values: &[Literal]) -> Option<String> {
        let Expr::Field { name, .. } = expr else {
            return None;
        };
        let field = field_schema(self.schema, name)?;
        if !field.pushdown || values.is_empty() {
            return None;
        }
        let first_kind = match &values[0] {
            Literal::String { .. } => LiteralKind::Text,
            Literal::Integer { .. } => LiteralKind::Integer,
            Literal::Float { .. } => LiteralKind::Real,
            Literal::Boolean { .. } | Literal::Timestamp { .. } => return None,
        };
        let all_same_kind = values.iter().all(|lit| {
            matches!(
                (first_kind, lit),
                (LiteralKind::Text, Literal::String { .. })
                    | (LiteralKind::Integer, Literal::Integer { .. })
                    | (LiteralKind::Real, Literal::Float { .. })
            )
        });
        if !all_same_kind || !field_affinity_compatible(field, first_kind) {
            return None;
        }

        let (type_name, params): (&str, Vec<SqlParam>) = match first_kind {
            LiteralKind::Text => (
                "text",
                values
                    .iter()
                    .filter_map(|lit| match lit {
                        Literal::String { value, .. } => Some(SqlParam::Text(value.clone())),
                        _ => None,
                    })
                    .collect(),
            ),
            LiteralKind::Integer => (
                "integer",
                values
                    .iter()
                    .filter_map(|lit| match lit {
                        Literal::Integer { value, .. } => Some(SqlParam::Int(*value)),
                        _ => None,
                    })
                    .collect(),
            ),
            LiteralKind::Real => (
                "real",
                values
                    .iter()
                    .filter_map(|lit| match lit {
                        Literal::Float { value, .. } => Some(SqlParam::Float(*value)),
                        _ => None,
                    })
                    .collect(),
            ),
        };
        let ident = quote_ident(name);
        self.params.extend(params);
        self.mismatches
            .push(format!("typeof({ident}) NOT IN ('null','{type_name}')"));
        let placeholders = vec!["?"; values.len()].join(", ");
        Some(format!(
            "((typeof({ident}) = '{type_name}') AND ({ident} IN ({placeholders})))"
        ))
    }

    fn compile_is_null(&mut self, expr: &Expr, negated: bool) -> Option<String> {
        let Expr::Field { name, .. } = expr else {
            return None;
        };
        if !field_is_pushdown(self.schema, name) {
            return None;
        }
        let ident = quote_ident(name);
        if negated {
            Some(format!("({ident} IS NOT NULL)"))
        } else {
            Some(format!("({ident} IS NULL)"))
        }
    }
}

fn quote_ident(name: &str) -> String {
    let escaped = name.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn sql_comp_op(op: CompOp) -> Option<&'static str> {
    match op {
        CompOp::Eq => Some("="),
        CompOp::Ne => Some("!="),
        CompOp::Lt => Some("<"),
        CompOp::Le => Some("<="),
        CompOp::Gt => Some(">"),
        CompOp::Ge => Some(">="),
        CompOp::Contains
        | CompOp::IContains
        | CompOp::StartsWith
        | CompOp::EndsWith
        | CompOp::Matches => None,
    }
}
