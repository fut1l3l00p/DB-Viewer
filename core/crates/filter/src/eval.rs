//! Streaming row evaluation with strict runtime storage typing.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use futileviewer_service::{CellValue, DatasetSchema, RowData};
use regex::{Regex, RegexBuilder};

use crate::ast::{CompOp, Expr, Literal};
use crate::schema_util::{field_index, field_timestamp_epoch};
use crate::timestamp::decode_to_utc_nanos;

const MAX_PATTERN_LEN: usize = 4096;
const MAX_REGEX_CACHE: usize = 256;
const REGEX_SIZE_LIMIT: usize = 10 * 1024 * 1024;

/// Result of evaluating a filter against one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalOutcome {
    pub matched: bool,
    pub type_mismatches: u64,
}

/// Evaluate `expr` for a single row.
pub fn eval_row(
    expr: &Expr,
    row: &RowData,
    schema: &DatasetSchema,
    tz_offset_secs: i32,
) -> EvalOutcome {
    let mut ctx = EvalCtx {
        row,
        schema,
        tz_offset_secs,
        mismatched: false,
    };
    let matched = ctx.eval_bool(expr);
    EvalOutcome {
        matched,
        type_mismatches: u64::from(ctx.mismatched),
    }
}

/// Shared Unicode case-insensitive substring check (used by streaming eval and
/// the `futileviewer_icontains` SQLite UDF).
pub(crate) fn icontains_impl(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// Shared regex matcher backed by a process-wide pattern cache.
pub(crate) fn regex_matches_impl(pattern: &str, text: &str) -> bool {
    cached_regex(pattern).is_some_and(|regex| regex.is_match(text))
}

pub(crate) fn regex_is_valid(pattern: &str) -> bool {
    pattern.len() <= MAX_PATTERN_LEN && compile_regex(pattern).is_some()
}

fn cached_regex(pattern: &str) -> Option<Regex> {
    if pattern.len() > MAX_PATTERN_LEN {
        return None;
    }
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = cache.lock() else {
        return compile_regex(pattern);
    };
    if let Some(entry) = guard.get(pattern) {
        return entry.clone();
    }
    let compiled = compile_regex(pattern);
    if guard.len() >= MAX_REGEX_CACHE {
        guard.clear();
    }
    guard.insert(pattern.to_string(), compiled.clone());
    compiled
}

fn compile_regex(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
}

#[derive(Debug, Clone)]
enum Value {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob { id: String, len: u64 },
    Bool(bool),
    Timestamp(i128),
}

struct EvalCtx<'a> {
    row: &'a RowData,
    schema: &'a DatasetSchema,
    tz_offset_secs: i32,
    mismatched: bool,
}

impl<'a> EvalCtx<'a> {
    fn fail<T>(&mut self) -> Result<T, ()> {
        self.mismatched = true;
        Err(())
    }

    fn cell_value(&self, name: &str) -> CellValue {
        field_index(self.schema, name)
            .and_then(|idx| self.row.values.get(idx))
            .cloned()
            .unwrap_or(CellValue::Null)
    }

    fn eval_bool(&mut self, expr: &Expr) -> bool {
        match expr {
            Expr::Not { expr, .. } => !self.eval_bool(expr),
            Expr::And { left, right, .. } => {
                let left_val = self.eval_bool(left);
                let right_val = self.eval_bool(right);
                left_val && right_val
            }
            Expr::Or { left, right, .. } => {
                let left_val = self.eval_bool(left);
                let right_val = self.eval_bool(right);
                left_val || right_val
            }
            Expr::Comparison {
                left, op, right, ..
            } => self.eval_comparison(left, *op, right),
            Expr::InSet { expr, values, .. } => self.eval_in_set(expr, values),
            Expr::IsNull { expr, negated, .. } => self.eval_is_null(expr, *negated),
            Expr::Literal(Literal::Boolean { value, .. }) => *value,
            _ => match self.eval_value(expr) {
                Ok(Value::Bool(value)) => value,
                Ok(Value::Null) => false,
                Ok(_) => {
                    self.mismatched = true;
                    false
                }
                Err(()) => false,
            },
        }
    }

    fn eval_value(&mut self, expr: &Expr) -> Result<Value, ()> {
        match expr {
            Expr::Literal(lit) => match lit {
                Literal::String { value, .. } => Ok(Value::Text(value.clone())),
                Literal::Integer { value, .. } => Ok(Value::Int(*value)),
                Literal::Float { value, .. } => Ok(Value::Float(*value)),
                Literal::Boolean { value, .. } => Ok(Value::Bool(*value)),
                Literal::Timestamp { value, .. } => {
                    match value.resolve_utc_nanos(self.tz_offset_secs) {
                        Some(nanos) => Ok(Value::Timestamp(nanos)),
                        None => self.fail(),
                    }
                }
            },
            Expr::Field { name, .. } => Ok(match self.cell_value(name) {
                CellValue::Null => Value::Null,
                CellValue::Int(v) => Value::Int(v),
                CellValue::Float(v) => Value::Float(v),
                CellValue::Text(v) => Value::Text(v),
                CellValue::BlobRef { id, len, .. } => Value::Blob {
                    id: id.as_str().to_string(),
                    len,
                },
            }),
            Expr::Function { name, args, .. } => {
                if args.len() != 1 {
                    return self.fail();
                }
                self.eval_function(name, &args[0])
            }
            Expr::Not { .. }
            | Expr::And { .. }
            | Expr::Or { .. }
            | Expr::Comparison { .. }
            | Expr::InSet { .. }
            | Expr::IsNull { .. } => Ok(Value::Bool(self.eval_bool(expr))),
        }
    }

    fn eval_function(&mut self, name: &str, arg: &Expr) -> Result<Value, ()> {
        if name == "ts" {
            return self.eval_ts(arg);
        }
        let value = self.eval_value(arg)?;
        match name {
            "len" => match value {
                Value::Null => Ok(Value::Null),
                Value::Text(text) => {
                    let count = i64::try_from(text.chars().count()).unwrap_or(i64::MAX);
                    Ok(Value::Int(count))
                }
                Value::Blob { len, .. } => Ok(Value::Int(i64::try_from(len).unwrap_or(i64::MAX))),
                _ => self.fail(),
            },
            "lower" => match value {
                Value::Null => Ok(Value::Null),
                Value::Text(text) => Ok(Value::Text(text.to_lowercase())),
                _ => self.fail(),
            },
            "upper" => match value {
                Value::Null => Ok(Value::Null),
                Value::Text(text) => Ok(Value::Text(text.to_uppercase())),
                _ => self.fail(),
            },
            "int" => self.eval_int(value),
            "text" => self.eval_text(value),
            _ => self.fail(),
        }
    }

    fn eval_ts(&mut self, arg: &Expr) -> Result<Value, ()> {
        if let Expr::Field { name, .. } = arg {
            let Some(epoch) = field_timestamp_epoch(self.schema, name) else {
                return self.fail();
            };
            let cell = self.cell_value(name);
            return match cell {
                CellValue::Null => Ok(Value::Null),
                CellValue::Int(_) | CellValue::Float(_) => {
                    match decode_to_utc_nanos(&cell, epoch) {
                        Some(nanos) => Ok(Value::Timestamp(nanos)),
                        None => self.fail(),
                    }
                }
                CellValue::Text(_) | CellValue::BlobRef { .. } => self.fail(),
            };
        }
        let value = self.eval_value(arg)?;
        match value {
            Value::Null => Ok(Value::Null),
            Value::Timestamp(_) => Ok(value),
            _ => self.fail(),
        }
    }

    fn eval_int(&mut self, value: Value) -> Result<Value, ()> {
        match value {
            Value::Null => Ok(Value::Null),
            Value::Int(v) => Ok(Value::Int(v)),
            Value::Float(v) => {
                if !v.is_finite() {
                    return self.fail();
                }
                let truncated = v.trunc();
                if (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&truncated)
                {
                    Ok(Value::Int(truncated as i64))
                } else {
                    self.fail()
                }
            }
            Value::Text(text) => match text.trim().parse::<i64>() {
                Ok(parsed) => Ok(Value::Int(parsed)),
                Err(_) => self.fail(),
            },
            Value::Bool(v) => Ok(Value::Int(if v { 1 } else { 0 })),
            Value::Blob { .. } | Value::Timestamp(_) => self.fail(),
        }
    }

    fn eval_text(&mut self, value: Value) -> Result<Value, ()> {
        match value {
            Value::Null => Ok(Value::Null),
            Value::Text(text) => Ok(Value::Text(text)),
            Value::Int(v) => Ok(Value::Text(v.to_string())),
            Value::Float(v) => Ok(Value::Text(v.to_string())),
            Value::Bool(v) => Ok(Value::Text(if v { "true" } else { "false" }.to_string())),
            Value::Blob { .. } | Value::Timestamp(_) => self.fail(),
        }
    }

    fn is_timestamp_trigger(expr: &Expr) -> bool {
        match expr {
            Expr::Literal(Literal::Timestamp { .. }) => true,
            Expr::Function { name, .. } => name == "ts",
            _ => false,
        }
    }

    fn eval_timestamp_operand(&mut self, expr: &Expr) -> Result<Value, ()> {
        match expr {
            Expr::Literal(Literal::Timestamp { value, .. }) => {
                match value.resolve_utc_nanos(self.tz_offset_secs) {
                    Some(nanos) => Ok(Value::Timestamp(nanos)),
                    None => self.fail(),
                }
            }
            Expr::Function { name, args, .. } if name == "ts" => {
                if args.len() != 1 {
                    return self.fail();
                }
                self.eval_ts(&args[0])
            }
            Expr::Field { name, .. } => {
                if let Some(epoch) = field_timestamp_epoch(self.schema, name) {
                    let cell = self.cell_value(name);
                    match cell {
                        CellValue::Null => Ok(Value::Null),
                        CellValue::Int(_) | CellValue::Float(_) => {
                            match decode_to_utc_nanos(&cell, epoch) {
                                Some(nanos) => Ok(Value::Timestamp(nanos)),
                                None => self.fail(),
                            }
                        }
                        CellValue::Text(_) | CellValue::BlobRef { .. } => self.fail(),
                    }
                } else {
                    self.eval_value(expr)
                }
            }
            _ => self.eval_value(expr),
        }
    }

    fn eval_comparison(&mut self, left: &Expr, op: CompOp, right: &Expr) -> bool {
        if op.is_text_op() {
            return self.eval_text_comparison(left, op, right);
        }

        let timestamp_mode = Self::is_timestamp_trigger(left) || Self::is_timestamp_trigger(right);
        let left_val = if timestamp_mode {
            self.eval_timestamp_operand(left)
        } else {
            self.eval_value(left)
        };
        let right_val = if timestamp_mode {
            self.eval_timestamp_operand(right)
        } else {
            self.eval_value(right)
        };
        let (Ok(left_val), Ok(right_val)) = (left_val, right_val) else {
            return false;
        };
        if matches!(left_val, Value::Null) || matches!(right_val, Value::Null) {
            return false;
        }
        self.compare_strict(left_val, right_val, op)
    }

    fn eval_text_comparison(&mut self, left: &Expr, op: CompOp, right: &Expr) -> bool {
        let (Ok(left_val), Ok(right_val)) = (self.eval_value(left), self.eval_value(right)) else {
            return false;
        };
        if matches!(left_val, Value::Null) || matches!(right_val, Value::Null) {
            return false;
        }
        match (left_val, right_val) {
            (Value::Text(a), Value::Text(b)) => match op {
                CompOp::Contains => a.contains(&b),
                CompOp::IContains => icontains_impl(&a, &b),
                CompOp::StartsWith => a.starts_with(&b),
                CompOp::EndsWith => a.ends_with(&b),
                CompOp::Matches => regex_matches_impl(&b, &a),
                _ => false,
            },
            _ => {
                self.mismatched = true;
                false
            }
        }
    }

    fn compare_strict(&mut self, left: Value, right: Value, op: CompOp) -> bool {
        let ordering = match (left, right) {
            (Value::Int(a), Value::Int(b)) => Some(a.cmp(&b)),
            (Value::Float(a), Value::Float(b)) => a.partial_cmp(&b),
            (Value::Text(a), Value::Text(b)) => Some(a.as_str().cmp(b.as_str())),
            (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(&b)),
            (Value::Timestamp(a), Value::Timestamp(b)) => Some(a.cmp(&b)),
            (
                Value::Blob {
                    id: id_a,
                    len: len_a,
                },
                Value::Blob {
                    id: id_b,
                    len: len_b,
                },
            ) => Some((len_a, id_a).cmp(&(len_b, id_b))),
            (Value::Null, _) | (_, Value::Null) => return false,
            _ => {
                self.mismatched = true;
                return false;
            }
        };
        let Some(ordering) = ordering else {
            return false;
        };
        match op {
            CompOp::Eq => ordering == Ordering::Equal,
            CompOp::Ne => ordering != Ordering::Equal,
            CompOp::Lt => ordering == Ordering::Less,
            CompOp::Le => ordering != Ordering::Greater,
            CompOp::Gt => ordering == Ordering::Greater,
            CompOp::Ge => ordering != Ordering::Less,
            _ => false,
        }
    }

    fn literal_to_value(&mut self, lit: &Literal) -> Result<Value, ()> {
        match lit {
            Literal::String { value, .. } => Ok(Value::Text(value.clone())),
            Literal::Integer { value, .. } => Ok(Value::Int(*value)),
            Literal::Float { value, .. } => Ok(Value::Float(*value)),
            Literal::Boolean { value, .. } => Ok(Value::Bool(*value)),
            Literal::Timestamp { value, .. } => {
                match value.resolve_utc_nanos(self.tz_offset_secs) {
                    Some(nanos) => Ok(Value::Timestamp(nanos)),
                    None => self.fail(),
                }
            }
        }
    }

    fn eval_in_set(&mut self, expr: &Expr, values: &[Literal]) -> bool {
        let timestamp_mode = Self::is_timestamp_trigger(expr)
            || values
                .iter()
                .any(|lit| matches!(lit, Literal::Timestamp { .. }));
        let value = if timestamp_mode {
            self.eval_timestamp_operand(expr)
        } else {
            self.eval_value(expr)
        };
        let Ok(value) = value else {
            return false;
        };
        if matches!(value, Value::Null) {
            return false;
        }

        let mut had_same_type = false;
        for lit in values {
            let Ok(candidate) = self.literal_to_value(lit) else {
                continue;
            };
            match same_type_equals(&value, &candidate) {
                Some(true) => return true,
                Some(false) => had_same_type = true,
                None => {}
            }
        }
        if !had_same_type {
            self.mismatched = true;
        }
        false
    }

    fn eval_is_null(&mut self, expr: &Expr, negated: bool) -> bool {
        match self.eval_value(expr) {
            Ok(Value::Null) => !negated,
            Ok(_) => negated,
            Err(()) => false,
        }
    }
}

fn same_type_equals(left: &Value, right: &Value) -> Option<bool> {
    match (left, right) {
        (Value::Int(a), Value::Int(b)) => Some(a == b),
        (Value::Float(a), Value::Float(b)) => Some(a == b),
        (Value::Text(a), Value::Text(b)) => Some(a == b),
        (Value::Bool(a), Value::Bool(b)) => Some(a == b),
        (Value::Timestamp(a), Value::Timestamp(b)) => Some(a == b),
        (
            Value::Blob {
                id: id_a,
                len: len_a,
            },
            Value::Blob {
                id: id_b,
                len: len_b,
            },
        ) => Some(len_a == len_b && id_a == id_b),
        _ => None,
    }
}
