//! Recursive-descent parser for the display filter DSL.

use crate::ast::{CompOp, Expr, Literal, Span};
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::lexer::{lex, Token, TokenKind};

/// Function names reserved by the DSL; a field with the same name must use
/// backtick syntax.
pub const FUNCTIONS: [&str; 6] = ["len", "lower", "upper", "ts", "int", "text"];

/// Parse a filter expression into an AST.
pub fn parse_filter(input: &str) -> Result<Expr, Diagnostic> {
    let tokens = lex(input)?;
    let mut parser = Parser { tokens, pos: 0 };
    let expr = parser.parse_expr()?;
    match parser.current_kind() {
        TokenKind::Eof => Ok(expr),
        _ => {
            let span = parser.current().span;
            Err(Diagnostic::new(
                DiagnosticKind::UnexpectedToken,
                "unexpected trailing token",
                span,
            ))
        }
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn current(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn current_kind(&self) -> &TokenKind {
        &self.current().kind
    }

    fn current_span(&self) -> Span {
        self.current().span
    }

    fn advance(&mut self) -> Token {
        let token = self.current().clone();
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
        token
    }

    fn at_eof(&self) -> bool {
        matches!(self.current_kind(), TokenKind::Eof)
    }

    fn parse_expr(&mut self) -> Result<Expr, Diagnostic> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_and()?;
        loop {
            if matches!(self.current_kind(), TokenKind::Or) {
                self.advance();
                let right = self.parse_and()?;
                let span = left.span().join(right.span());
                left = Expr::Or {
                    left: Box::new(left),
                    right: Box::new(right),
                    span,
                };
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_not()?;
        loop {
            if matches!(self.current_kind(), TokenKind::And) {
                self.advance();
                let right = self.parse_not()?;
                let span = left.span().join(right.span());
                left = Expr::And {
                    left: Box::new(left),
                    right: Box::new(right),
                    span,
                };
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, Diagnostic> {
        if matches!(self.current_kind(), TokenKind::Not) {
            let op_span = self.current_span();
            self.advance();
            if self.at_eof() {
                return Err(Diagnostic::new(
                    DiagnosticKind::MissingOperand,
                    "expected expression after 'not'",
                    Span::new(op_span.end, op_span.end),
                ));
            }
            let inner = self.parse_not()?;
            let span = op_span.join(inner.span());
            Ok(Expr::Not {
                expr: Box::new(inner),
                span,
            })
        } else {
            self.parse_comparison()
        }
    }

    fn parse_comparison(&mut self) -> Result<Expr, Diagnostic> {
        let left = self.parse_postfix()?;

        if matches!(self.current_kind(), TokenKind::In) {
            let in_token = self.advance();
            return self.parse_in_set(left, in_token.span);
        }

        let Some(op) = self.peek_comp_op() else {
            return Ok(left);
        };
        if matches!(left, Expr::IsNull { .. }) {
            let span = self.current_span();
            return Err(Diagnostic::new(
                DiagnosticKind::UnexpectedToken,
                "`is null` cannot be combined with a comparison operator",
                span,
            ));
        }
        let op_span = self.current_span();
        self.advance();
        self.ensure_operand_after(op_span.end)?;
        let right = self.parse_postfix()?;
        let span = left.span().join(right.span());
        let comparison = Expr::Comparison {
            left: Box::new(left),
            op,
            op_span,
            right: Box::new(right),
            span,
        };

        if self.peek_comp_op().is_some() || matches!(self.current_kind(), TokenKind::In) {
            let chain_span = self.current_span();
            return Err(Diagnostic::new(
                DiagnosticKind::ChainedComparison,
                "comparison operators cannot be chained without parentheses",
                chain_span,
            ));
        }
        Ok(comparison)
    }

    fn parse_in_set(&mut self, left: Expr, in_span: Span) -> Result<Expr, Diagnostic> {
        self.ensure_operand_after(in_span.end)?;
        if !matches!(self.current_kind(), TokenKind::LBrace) {
            return Err(Diagnostic::new(
                DiagnosticKind::UnexpectedToken,
                "expected '{' after 'in'",
                self.current_span(),
            ));
        }
        let open = self.advance();
        let mut values = Vec::new();
        if matches!(self.current_kind(), TokenKind::RBrace) {
            let close = self.advance();
            return Err(Diagnostic::new(
                DiagnosticKind::EmptySet,
                "`in` set must contain at least one literal",
                open.span.join(close.span),
            ));
        }
        loop {
            let literal = self.parse_literal()?;
            values.push(literal);
            match self.current_kind() {
                TokenKind::Comma => {
                    self.advance();
                    if matches!(self.current_kind(), TokenKind::RBrace | TokenKind::Eof) {
                        return Err(Diagnostic::new(
                            DiagnosticKind::UnexpectedToken,
                            "expected literal after ',' in set",
                            self.current_span(),
                        ));
                    }
                }
                TokenKind::RBrace => {
                    let close = self.advance();
                    let span = left.span().join(close.span);
                    return Ok(Expr::InSet {
                        expr: Box::new(left),
                        values,
                        span,
                    });
                }
                _ => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::UnexpectedToken,
                        "expected ',' or '}' in set",
                        self.current_span(),
                    ));
                }
            }
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_primary()?;
        if matches!(self.current_kind(), TokenKind::Is) {
            self.advance();
            let negated = if matches!(self.current_kind(), TokenKind::Not) {
                self.advance();
                true
            } else {
                false
            };
            if !matches!(self.current_kind(), TokenKind::Null) {
                return Err(Diagnostic::new(
                    DiagnosticKind::UnexpectedToken,
                    "expected 'null' after 'is'",
                    self.current_span(),
                ));
            }
            let null_token = self.advance();
            let span = expr.span().join(null_token.span);
            if self.peek_comp_op().is_some() || matches!(self.current_kind(), TokenKind::In) {
                let current = self.current_span();
                return Err(Diagnostic::new(
                    DiagnosticKind::UnexpectedToken,
                    "`is null` cannot be combined with a comparison operator",
                    current,
                ));
            }
            expr = Expr::IsNull {
                expr: Box::new(expr),
                negated,
                span,
            };
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, Diagnostic> {
        if self.at_eof() {
            let span = self.current_span();
            return Err(Diagnostic::new(
                DiagnosticKind::MissingOperand,
                "expected expression but reached end of input",
                span,
            ));
        }
        match self.current_kind().clone() {
            TokenKind::String(value) => {
                let span = self.advance().span;
                Ok(Expr::Literal(Literal::String { value, span }))
            }
            TokenKind::Int(value) => {
                let span = self.advance().span;
                Ok(Expr::Literal(Literal::Integer { value, span }))
            }
            TokenKind::Float(value) => {
                let span = self.advance().span;
                Ok(Expr::Literal(Literal::Float { value, span }))
            }
            TokenKind::Bool(value) => {
                let span = self.advance().span;
                Ok(Expr::Literal(Literal::Boolean { value, span }))
            }
            TokenKind::Timestamp(value) => {
                let span = self.advance().span;
                Ok(Expr::Literal(Literal::Timestamp { value, span }))
            }
            TokenKind::BacktickIdent(name) => {
                let span = self.advance().span;
                Ok(Expr::Field { name, span })
            }
            TokenKind::Ident(name) => {
                let name_span = self.advance().span;
                if matches!(self.current_kind(), TokenKind::LParen) {
                    return self.parse_function_call(name, name_span);
                }
                if FUNCTIONS.contains(&name.as_str())
                    && !matches!(self.current_kind(), TokenKind::RParen)
                {
                    return Err(Diagnostic::new(
                        DiagnosticKind::UnexpectedToken,
                        format!("function name '{name}' must be called with parentheses; use backticks for a field"),
                        name_span,
                    ));
                }
                Ok(Expr::Field {
                    name,
                    span: name_span,
                })
            }
            TokenKind::LParen => {
                let open = self.advance();
                if self.at_eof() {
                    return Err(Diagnostic::new(
                        DiagnosticKind::UnmatchedParen,
                        "unmatched '('",
                        open.span,
                    ));
                }
                let inner = self.parse_expr()?;
                if matches!(self.current_kind(), TokenKind::RParen) {
                    self.advance();
                    Ok(inner)
                } else if self.at_eof() {
                    Err(Diagnostic::new(
                        DiagnosticKind::UnmatchedParen,
                        "unmatched '('",
                        open.span,
                    ))
                } else {
                    Err(Diagnostic::new(
                        DiagnosticKind::UnmatchedParen,
                        "expected ')' to close parenthesized expression",
                        open.span,
                    ))
                }
            }
            TokenKind::RParen => Err(Diagnostic::new(
                DiagnosticKind::UnmatchedParen,
                "unmatched ')'",
                self.current_span(),
            )),
            _ => {
                let span = self.current_span();
                Err(Diagnostic::new(
                    DiagnosticKind::UnexpectedToken,
                    "unexpected token where an expression was expected",
                    span,
                ))
            }
        }
    }

    fn parse_function_call(&mut self, name: String, name_span: Span) -> Result<Expr, Diagnostic> {
        let open = self.advance();
        let mut args = Vec::new();
        if matches!(self.current_kind(), TokenKind::RParen) {
            let close = self.advance();
            let span = name_span.join(close.span);
            return Ok(Expr::Function {
                name,
                name_span,
                args,
                span,
            });
        }
        loop {
            let arg = self.parse_expr()?;
            args.push(arg);
            match self.current_kind() {
                TokenKind::Comma => {
                    self.advance();
                    if matches!(self.current_kind(), TokenKind::RParen | TokenKind::Eof) {
                        return Err(Diagnostic::new(
                            DiagnosticKind::MissingOperand,
                            "expected function argument after ','",
                            self.current_span(),
                        ));
                    }
                }
                TokenKind::RParen => {
                    let close = self.advance();
                    let span = name_span.join(close.span);
                    return Ok(Expr::Function {
                        name,
                        name_span,
                        args,
                        span,
                    });
                }
                TokenKind::Eof => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::UnmatchedParen,
                        "unmatched '(' in function call",
                        open.span,
                    ));
                }
                _ => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::UnexpectedToken,
                        "expected ',' or ')' in function call",
                        self.current_span(),
                    ));
                }
            }
        }
    }

    fn parse_literal(&mut self) -> Result<Literal, Diagnostic> {
        match self.current_kind().clone() {
            TokenKind::String(value) => {
                let span = self.advance().span;
                Ok(Literal::String { value, span })
            }
            TokenKind::Int(value) => {
                let span = self.advance().span;
                Ok(Literal::Integer { value, span })
            }
            TokenKind::Float(value) => {
                let span = self.advance().span;
                Ok(Literal::Float { value, span })
            }
            TokenKind::Bool(value) => {
                let span = self.advance().span;
                Ok(Literal::Boolean { value, span })
            }
            TokenKind::Timestamp(value) => {
                let span = self.advance().span;
                Ok(Literal::Timestamp { value, span })
            }
            _ => Err(Diagnostic::new(
                DiagnosticKind::UnexpectedToken,
                "expected a literal in set",
                self.current_span(),
            )),
        }
    }

    fn ensure_operand_after(&self, end: usize) -> Result<(), Diagnostic> {
        if self.at_eof() {
            return Err(Diagnostic::new(
                DiagnosticKind::MissingOperand,
                "expected operand after operator",
                Span::new(end, end),
            ));
        }
        Ok(())
    }

    fn peek_comp_op(&self) -> Option<CompOp> {
        match self.current_kind() {
            TokenKind::EqEq | TokenKind::EqKeyword => Some(CompOp::Eq),
            TokenKind::NotEq | TokenKind::NeKeyword => Some(CompOp::Ne),
            TokenKind::Lt => Some(CompOp::Lt),
            TokenKind::Le => Some(CompOp::Le),
            TokenKind::Gt => Some(CompOp::Gt),
            TokenKind::Ge => Some(CompOp::Ge),
            TokenKind::Contains => Some(CompOp::Contains),
            TokenKind::IContains => Some(CompOp::IContains),
            TokenKind::StartsWith => Some(CompOp::StartsWith),
            TokenKind::EndsWith => Some(CompOp::EndsWith),
            TokenKind::Matches => Some(CompOp::Matches),
            _ => None,
        }
    }
}
