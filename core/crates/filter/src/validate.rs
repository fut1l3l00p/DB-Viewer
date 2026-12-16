//! Static validation of filter ASTs against a [`DatasetSchema`].

use forensic_db_service::{DatasetSchema, FilterDiagnostic, FilterValidation};

use crate::ast::{CompOp, Expr, Literal, Span};
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::parser::{parse_filter, FUNCTIONS};
use crate::pushdown::compile_sqlite_where;
use crate::schema_util::{field_schema, field_timestamp_epoch};
use crate::timestamp::DEFAULT_TZ_OFFSET_SECS;

/// Parse and validate a filter expression against `schema`.
pub fn validate_filter(input: &str, schema: &DatasetSchema) -> (Option<Expr>, FilterValidation) {
    let expr = match parse_filter(input) {
        Ok(expr) => expr,
        Err(diag) => {
            return (
                None,
                FilterValidation {
                    valid: false,
                    pushdown_supported: false,
                    diagnostics: vec![to_filter_diagnostic(diag)],
                },
            );
        }
    };

    let diagnostics = validate_ast(&expr, schema);
    if !diagnostics.is_empty() {
        return (
            None,
            FilterValidation {
                valid: false,
                pushdown_supported: false,
                diagnostics: diagnostics
                    .into_iter()
                    .map(to_filter_diagnostic)
                    .collect(),
            },
        );
    }

    let pushdown_supported = compile_sqlite_where(&expr, schema, DEFAULT_TZ_OFFSET_SECS).is_some();
    (
        Some(expr),
        FilterValidation {
            valid: true,
            pushdown_supported,
            diagnostics: Vec::new(),
        },
    )
}

fn to_filter_diagnostic(diag: Diagnostic) -> FilterDiagnostic {
    FilterDiagnostic {
        message: format!("{}: {}", diag.kind.as_str(), diag.message),
        span_start: diag.span.start,
        span_end: diag.span.end,
    }
}

/// Validate an already parsed AST and return typed diagnostics.
pub fn validate_ast(expr: &Expr, schema: &DatasetSchema) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let _ = validate_expr(expr, schema, &mut diagnostics);
    diagnostics
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticType {
    Integer,
    Real,
    Text,
    Blob,
    Timestamp,
    Boolean,
    Any,
}

#[derive(Debug, Clone, Copy)]
struct StaticInfo {
    ty: StaticType,
    direct_field: bool,
}

impl StaticInfo {
    fn new(ty: StaticType) -> Self {
        Self {
            ty,
            direct_field: false,
        }
    }

    fn field(ty: StaticType) -> Self {
        Self {
            ty,
            direct_field: true,
        }
    }
}

fn field_static_type(field: &forensic_db_service::FieldSchema) -> StaticType {
    let source = if field.storage_affinity.trim().is_empty() {
        field.declared_type.to_ascii_uppercase()
    } else {
        field.storage_affinity.to_ascii_uppercase()
    };
    if source.contains("INT") {
        StaticType::Integer
    } else if source.contains("REAL") || source.contains("FLOA") || source.contains("DOUB") {
        StaticType::Real
    } else if source.contains("CHAR") || source.contains("CLOB") || source.contains("TEXT") {
        StaticType::Text
    } else if source.contains("BLOB") || source.is_empty() {
        StaticType::Blob
    } else {
        StaticType::Any
    }
}

fn validate_expr(expr: &Expr, schema: &DatasetSchema, diags: &mut Vec<Diagnostic>) -> StaticInfo {
    match expr {
        Expr::Literal(lit) => match lit {
            Literal::String { .. } => StaticInfo::new(StaticType::Text),
            Literal::Integer { .. } => StaticInfo::new(StaticType::Integer),
            Literal::Float { .. } => StaticInfo::new(StaticType::Real),
            Literal::Boolean { .. } => StaticInfo::new(StaticType::Boolean),
            Literal::Timestamp { .. } => StaticInfo::new(StaticType::Timestamp),
        },
        Expr::Field { name, span } => match field_schema(schema, name) {
            Some(field) => StaticInfo::field(field_static_type(field)),
            None => {
                diags.push(Diagnostic::new(
                    DiagnosticKind::UnknownField,
                    format!("unknown field '{name}'"),
                    *span,
                ));
                StaticInfo::new(StaticType::Any)
            }
        },
        Expr::Function {
            name,
            name_span,
            args,
            span,
        } => validate_function(name, *name_span, args, *span, schema, diags),
        Expr::Not { expr, span } => {
            let info = validate_expr(expr, schema, diags);
            if info.ty != StaticType::Boolean && info.ty != StaticType::Any {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "'not' requires a boolean operand",
                    *span,
                ));
            }
            StaticInfo::new(StaticType::Boolean)
        }
        Expr::And { left, right, .. } | Expr::Or { left, right, .. } => {
            let left_info = validate_expr(left, schema, diags);
            let right_info = validate_expr(right, schema, diags);
            if left_info.ty != StaticType::Boolean && left_info.ty != StaticType::Any {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "logical operator requires boolean operands",
                    left.span(),
                ));
            }
            if right_info.ty != StaticType::Boolean && right_info.ty != StaticType::Any {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "logical operator requires boolean operands",
                    right.span(),
                ));
            }
            StaticInfo::new(StaticType::Boolean)
        }
        Expr::Comparison {
            left,
            op,
            op_span,
            right,
            span,
        } => {
            let left_info = validate_expr(left, schema, diags);
            let right_info = validate_expr(right, schema, diags);
            if op.is_text_op() {
                if !left_info.direct_field
                    && !matches!(left_info.ty, StaticType::Text | StaticType::Any)
                {
                    diags.push(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        "string operator requires a text left operand",
                        left.span(),
                    ));
                }
                if !right_info.direct_field
                    && !matches!(right_info.ty, StaticType::Text | StaticType::Any)
                {
                    diags.push(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        "string operator requires a text right operand",
                        right.span(),
                    ));
                }
                if *op == CompOp::Matches {
                    match right.as_ref() {
                        Expr::Literal(Literal::String {
                            value,
                            span: lit_span,
                        }) => {
                            if regex::Regex::new(value).is_err() {
                                diags.push(Diagnostic::new(
                                    DiagnosticKind::InvalidRegex,
                                    "invalid regular expression pattern",
                                    *lit_span,
                                ));
                            }
                        }
                        _ => {
                            diags.push(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                "matches requires a string literal pattern",
                                *op_span,
                            ));
                        }
                    }
                }
            } else if !left_info.direct_field
                && !right_info.direct_field
                && left_info.ty != StaticType::Any
                && right_info.ty != StaticType::Any
                && left_info.ty != right_info.ty
            {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "comparison operands have incompatible types",
                    *span,
                ));
            }
            StaticInfo::new(StaticType::Boolean)
        }
        Expr::InSet { expr, .. } => {
            let _ = validate_expr(expr, schema, diags);
            StaticInfo::new(StaticType::Boolean)
        }
        Expr::IsNull { expr, .. } => {
            let _ = validate_expr(expr, schema, diags);
            StaticInfo::new(StaticType::Boolean)
        }
    }
}

fn validate_function(
    name: &str,
    name_span: Span,
    args: &[Expr],
    call_span: Span,
    schema: &DatasetSchema,
    diags: &mut Vec<Diagnostic>,
) -> StaticInfo {
    if !FUNCTIONS.contains(&name) {
        diags.push(Diagnostic::new(
            DiagnosticKind::UnknownFunction,
            format!("unknown function '{name}'"),
            name_span,
        ));
        return StaticInfo::new(StaticType::Any);
    }

    if args.len() != 1 {
        diags.push(Diagnostic::new(
            DiagnosticKind::WrongArity,
            format!("function '{name}' expects exactly 1 argument"),
            name_span,
        ));
        for arg in args {
            let _ = validate_expr(arg, schema, diags);
        }
        return StaticInfo::new(StaticType::Any);
    }

    let arg = &args[0];
    let arg_info = validate_expr(arg, schema, diags);

    match name {
        "len" => {
            if !arg_info.direct_field
                && !matches!(
                    arg_info.ty,
                    StaticType::Text | StaticType::Blob | StaticType::Any
                )
            {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "len() requires text or blob input",
                    arg.span(),
                ));
            }
            StaticInfo::new(StaticType::Integer)
        }
        "lower" | "upper" => {
            if !arg_info.direct_field
                && !matches!(arg_info.ty, StaticType::Text | StaticType::Any)
            {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{name}() requires text input"),
                    arg.span(),
                ));
            }
            StaticInfo::new(StaticType::Text)
        }
        "ts" => {
            if let Expr::Field {
                name: field_name, ..
            } = arg
            {
                if field_schema(schema, field_name).is_some()
                    && field_timestamp_epoch(schema, field_name).is_none()
                {
                    diags.push(Diagnostic::new(
                        DiagnosticKind::MissingSemantic,
                        format!(
                            "field '{field_name}' has no timestamp epoch semantic annotation"
                        ),
                        name_span,
                    ));
                }
            } else {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "ts() requires a schema field argument",
                    call_span,
                ));
            }
            StaticInfo::new(StaticType::Timestamp)
        }
        "int" => {
            if !arg_info.direct_field
                && matches!(arg_info.ty, StaticType::Blob | StaticType::Timestamp)
            {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "int() cannot convert this operand type",
                    arg.span(),
                ));
            }
            StaticInfo::new(StaticType::Integer)
        }
        "text" => {
            if !arg_info.direct_field
                && matches!(arg_info.ty, StaticType::Blob | StaticType::Timestamp)
            {
                diags.push(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    "text() cannot convert this operand type",
                    arg.span(),
                ));
            }
            StaticInfo::new(StaticType::Text)
        }
        _ => StaticInfo::new(StaticType::Any),
    }
}
