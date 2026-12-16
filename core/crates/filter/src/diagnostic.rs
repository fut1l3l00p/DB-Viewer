//! Structured filter diagnostics with typed kinds and byte spans.

use crate::ast::Span;

/// Diagnostic category names defined by `docs/dsl-spec.md` §6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    UnterminatedString,
    UnterminatedIdentifier,
    InvalidEscape,
    InvalidNumber,
    InvalidTimestamp,
    MissingOperand,
    EmptySet,
    UnexpectedToken,
    UnmatchedParen,
    ChainedComparison,
    UnknownField,
    UnknownFunction,
    WrongArity,
    TypeError,
    MissingSemantic,
    InvalidRegex,
}

impl DiagnosticKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            DiagnosticKind::UnterminatedString => "unterminated_string",
            DiagnosticKind::UnterminatedIdentifier => "unterminated_identifier",
            DiagnosticKind::InvalidEscape => "invalid_escape",
            DiagnosticKind::InvalidNumber => "invalid_number",
            DiagnosticKind::InvalidTimestamp => "invalid_timestamp",
            DiagnosticKind::MissingOperand => "missing_operand",
            DiagnosticKind::EmptySet => "empty_set",
            DiagnosticKind::UnexpectedToken => "unexpected_token",
            DiagnosticKind::UnmatchedParen => "unmatched_paren",
            DiagnosticKind::ChainedComparison => "chained_comparison",
            DiagnosticKind::UnknownField => "unknown_field",
            DiagnosticKind::UnknownFunction => "unknown_function",
            DiagnosticKind::WrongArity => "wrong_arity",
            DiagnosticKind::TypeError => "type_error",
            DiagnosticKind::MissingSemantic => "missing_semantic",
            DiagnosticKind::InvalidRegex => "invalid_regex",
        }
    }
}

/// One lex/parse/validation diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: DiagnosticKind,
    pub message: String,
    pub span: Span,
}

impl Diagnostic {
    pub fn new(kind: DiagnosticKind, message: impl Into<String>, span: Span) -> Self {
        Self {
            kind,
            message: message.into(),
            span,
        }
    }
}
