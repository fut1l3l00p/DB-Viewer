//! Abstract syntax tree for the display filter DSL (`docs/dsl-spec.md`).
//!
//! Every node carries UTF-8 byte spans so diagnostics can point back into the
//! original expression without re-lexing.

use crate::timestamp::TimestampLiteral;

/// Half-open UTF-8 byte range `[start, end)` in the source expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn join(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

/// A literal value in the DSL.
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    String { value: String, span: Span },
    Integer { value: i64, span: Span },
    Float { value: f64, span: Span },
    Boolean { value: bool, span: Span },
    Timestamp { value: TimestampLiteral, span: Span },
}

impl Literal {
    pub fn span(&self) -> Span {
        match self {
            Literal::String { span, .. }
            | Literal::Integer { span, .. }
            | Literal::Float { span, .. }
            | Literal::Boolean { span, .. }
            | Literal::Timestamp { span, .. } => *span,
        }
    }
}

/// Comparison and text-matching operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    IContains,
    StartsWith,
    EndsWith,
    Matches,
}

impl CompOp {
    pub fn is_text_op(self) -> bool {
        matches!(
            self,
            CompOp::Contains
                | CompOp::IContains
                | CompOp::StartsWith
                | CompOp::EndsWith
                | CompOp::Matches
        )
    }

    pub fn flip(self) -> CompOp {
        match self {
            CompOp::Lt => CompOp::Gt,
            CompOp::Le => CompOp::Ge,
            CompOp::Gt => CompOp::Lt,
            CompOp::Ge => CompOp::Le,
            other => other,
        }
    }
}

/// Filter expression AST.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Literal(Literal),
    Field {
        name: String,
        span: Span,
    },
    Function {
        name: String,
        name_span: Span,
        args: Vec<Expr>,
        span: Span,
    },
    Not {
        expr: Box<Expr>,
        span: Span,
    },
    And {
        left: Box<Expr>,
        right: Box<Expr>,
        span: Span,
    },
    Or {
        left: Box<Expr>,
        right: Box<Expr>,
        span: Span,
    },
    Comparison {
        left: Box<Expr>,
        op: CompOp,
        op_span: Span,
        right: Box<Expr>,
        span: Span,
    },
    InSet {
        expr: Box<Expr>,
        values: Vec<Literal>,
        span: Span,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Expr::Literal(lit) => lit.span(),
            Expr::Field { span, .. }
            | Expr::Function { span, .. }
            | Expr::Not { span, .. }
            | Expr::And { span, .. }
            | Expr::Or { span, .. }
            | Expr::Comparison { span, .. }
            | Expr::InSet { span, .. }
            | Expr::IsNull { span, .. } => *span,
        }
    }
}
