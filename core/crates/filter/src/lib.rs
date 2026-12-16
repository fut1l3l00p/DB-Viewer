//! Display filter DSL: lexer, parser, validator, streaming evaluator and
//! SQLite pushdown for ForensicDB Viewer (M2).
//!
//! The public contract follows `docs/dsl-spec.md`: syntax errors carry UTF-8
//! byte spans, strict runtime storage typing produces per-row mismatch counts,
//! and pushdown compilation returns `None` whenever exact equivalence with the
//! streaming evaluator cannot be guaranteed.

pub mod ast;
pub mod diagnostic;
pub mod eval;
pub mod lexer;
pub mod parser;
pub mod pushdown;
pub(crate) mod schema_util;
pub mod sqlite;
pub mod timestamp;
pub mod validate;

pub use ast::{CompOp, Expr, Literal, Span};
pub use diagnostic::{Diagnostic, DiagnosticKind};
pub use eval::{eval_row, EvalOutcome};
pub use parser::parse_filter;
pub use pushdown::{compile_sqlite_where, CompiledWhere, SqlParam};
pub use sqlite::register_filter_udfs;
pub use timestamp::{
    decode_timestamp, guess_candidate_epochs, parse_time_literal, DecodedTimestamp,
    TimestampCandidate, TimestampEpoch, TimestampLiteral, DEFAULT_TZ_OFFSET_SECS,
};
pub use validate::{validate_ast, validate_filter};
