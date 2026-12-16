//! UTF-8 aware lexer for the display filter DSL.

use crate::ast::Span;
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::timestamp::TimestampLiteral;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TokenKind {
    Ident(String),
    BacktickIdent(String),
    String(String),
    Int(i64),
    Float(f64),
    Timestamp(TimestampLiteral),
    Bool(bool),
    Or,
    And,
    Not,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
    EqKeyword,
    NeKeyword,
    Contains,
    IContains,
    StartsWith,
    EndsWith,
    Matches,
    In,
    Is,
    Null,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Eof,
}

pub(crate) fn lex(input: &str) -> Result<Vec<Token>, Diagnostic> {
    let mut lexer = Lexer { input, pos: 0 };
    lexer.lex_all()
}

struct Lexer<'a> {
    input: &'a str,
    pos: usize,
}

struct Tok {
    kind: TokenKind,
    start: usize,
    end: usize,
}

impl<'a> Lexer<'a> {
    fn lex_all(&mut self) -> Result<Vec<Token>, Diagnostic> {
        let mut tokens = Vec::new();
        while self.pos < self.input.len() {
            let ch = self.peek_char().expect("position within input");
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
                continue;
            }
            let start = self.pos;
            let token = match ch {
                '"' => self.lex_string()?,
                '`' => self.lex_backtick()?,
                '(' => self.single(TokenKind::LParen, start),
                ')' => self.single(TokenKind::RParen, start),
                '{' => self.single(TokenKind::LBrace, start),
                '}' => self.single(TokenKind::RBrace, start),
                ',' => self.single(TokenKind::Comma, start),
                '&' => {
                    if self.peek_next_char() == Some('&') {
                        self.double(TokenKind::And, start)
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::UnexpectedToken,
                            "unexpected character '&'",
                            Span::new(start, start + 1),
                        ));
                    }
                }
                '|' => {
                    if self.peek_next_char() == Some('|') {
                        self.double(TokenKind::Or, start)
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::UnexpectedToken,
                            "unexpected character '|'",
                            Span::new(start, start + 1),
                        ));
                    }
                }
                '=' => {
                    if self.peek_next_char() == Some('=') {
                        self.double(TokenKind::EqEq, start)
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::UnexpectedToken,
                            "unexpected single '='; use '==' for equality",
                            Span::new(start, start + 1),
                        ));
                    }
                }
                '!' => {
                    if self.peek_next_char() == Some('=') {
                        self.double(TokenKind::NotEq, start)
                    } else {
                        self.single(TokenKind::Not, start)
                    }
                }
                '<' => {
                    if self.peek_next_char() == Some('=') {
                        self.double(TokenKind::Le, start)
                    } else {
                        self.single(TokenKind::Lt, start)
                    }
                }
                '>' => {
                    if self.peek_next_char() == Some('=') {
                        self.double(TokenKind::Ge, start)
                    } else {
                        self.single(TokenKind::Gt, start)
                    }
                }
                '-' => {
                    if self.peek_next_char().is_some_and(|c| c.is_ascii_digit()) {
                        self.lex_number()?
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::UnexpectedToken,
                            "unexpected character '-'",
                            Span::new(start, start + 1),
                        ));
                    }
                }
                c if c.is_ascii_digit() => self.lex_number_or_timestamp()?,
                c if is_ident_start(c) => self.lex_identifier()?,
                other => {
                    let end = start + other.len_utf8();
                    return Err(Diagnostic::new(
                        DiagnosticKind::UnexpectedToken,
                        format!("unexpected character '{other}'"),
                        Span::new(start, end),
                    ));
                }
            };
            tokens.push(Token {
                kind: token.kind,
                span: Span::new(token.start, token.end),
            });
        }
        let end = self.input.len();
        tokens.push(Token {
            kind: TokenKind::Eof,
            span: Span::new(end, end),
        });
        Ok(tokens)
    }

    fn single(&mut self, kind: TokenKind, start: usize) -> Tok {
        self.pos += 1;
        Tok {
            kind,
            start,
            end: self.pos,
        }
    }

    fn double(&mut self, kind: TokenKind, start: usize) -> Tok {
        self.pos += 2;
        Tok {
            kind,
            start,
            end: self.pos,
        }
    }

    fn peek_char(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn peek_next_char(&self) -> Option<char> {
        let mut chars = self.input[self.pos..].chars();
        chars.next()?;
        chars.next()
    }

    fn lex_identifier(&mut self) -> Result<Tok, Diagnostic> {
        let start = self.pos;
        let mut end = start;
        for (offset, ch) in self.input[start..].char_indices() {
            if offset == 0 {
                if !is_ident_start(ch) {
                    break;
                }
            } else if !is_ident_continue(ch) {
                break;
            }
            end = start + offset + ch.len_utf8();
        }
        self.pos = end;
        let text = &self.input[start..end];
        let kind = match text {
            "or" => TokenKind::Or,
            "and" => TokenKind::And,
            "not" => TokenKind::Not,
            "in" => TokenKind::In,
            "is" => TokenKind::Is,
            "null" => TokenKind::Null,
            "true" => TokenKind::Bool(true),
            "false" => TokenKind::Bool(false),
            "eq" => TokenKind::EqKeyword,
            "ne" => TokenKind::NeKeyword,
            "contains" => TokenKind::Contains,
            "icontains" => TokenKind::IContains,
            "starts_with" => TokenKind::StartsWith,
            "ends_with" => TokenKind::EndsWith,
            "matches" => TokenKind::Matches,
            _ => TokenKind::Ident(text.to_string()),
        };
        Ok(Tok { kind, start, end })
    }

    fn lex_string(&mut self) -> Result<Tok, Diagnostic> {
        let start = self.pos;
        self.pos += 1;
        let mut value = String::new();
        while let Some(ch) = self.peek_char() {
            match ch {
                '"' => {
                    self.pos += 1;
                    return Ok(Tok {
                        kind: TokenKind::String(value),
                        start,
                        end: self.pos,
                    });
                }
                '\\' => {
                    let escape_start = self.pos;
                    self.pos += 1;
                    let Some(next) = self.peek_char() else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::UnterminatedString,
                            "unterminated string literal",
                            Span::new(start, self.input.len()),
                        ));
                    };
                    match next {
                        '"' => {
                            value.push('"');
                            self.pos += 1;
                        }
                        '\\' => {
                            value.push('\\');
                            self.pos += 1;
                        }
                        'n' => {
                            value.push('\n');
                            self.pos += 1;
                        }
                        'r' => {
                            value.push('\r');
                            self.pos += 1;
                        }
                        't' => {
                            value.push('\t');
                            self.pos += 1;
                        }
                        'u' => {
                            self.pos += 1;
                            let mut hex = String::new();
                            for _ in 0..4 {
                                match self.peek_char() {
                                    Some(c) if c.is_ascii_hexdigit() => {
                                        hex.push(c);
                                        self.pos += c.len_utf8();
                                    }
                                    _ => {
                                        let end = self.pos;
                                        return Err(Diagnostic::new(
                                            DiagnosticKind::InvalidEscape,
                                            "invalid unicode escape; expected \\uHHHH",
                                            Span::new(escape_start, end),
                                        ));
                                    }
                                }
                            }
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                Diagnostic::new(
                                    DiagnosticKind::InvalidEscape,
                                    "invalid unicode escape",
                                    Span::new(escape_start, self.pos),
                                )
                            })?;
                            let decoded = char::from_u32(code).ok_or_else(|| {
                                Diagnostic::new(
                                    DiagnosticKind::InvalidEscape,
                                    "unicode escape is not a valid scalar value",
                                    Span::new(escape_start, self.pos),
                                )
                            })?;
                            value.push(decoded);
                        }
                        other => {
                            let end = self.pos + other.len_utf8();
                            return Err(Diagnostic::new(
                                DiagnosticKind::InvalidEscape,
                                format!("invalid string escape '\\{other}'"),
                                Span::new(escape_start, end),
                            ));
                        }
                    }
                }
                _ => {
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(Diagnostic::new(
            DiagnosticKind::UnterminatedString,
            "unterminated string literal",
            Span::new(start, self.input.len()),
        ))
    }

    fn lex_backtick(&mut self) -> Result<Tok, Diagnostic> {
        let start = self.pos;
        self.pos += 1;
        let mut value = String::new();
        while let Some(ch) = self.peek_char() {
            match ch {
                '`' => {
                    self.pos += 1;
                    return Ok(Tok {
                        kind: TokenKind::BacktickIdent(value),
                        start,
                        end: self.pos,
                    });
                }
                '\\' => {
                    let escape_start = self.pos;
                    self.pos += 1;
                    match self.peek_char() {
                        Some('\\') => {
                            value.push('\\');
                            self.pos += 1;
                        }
                        Some('`') => {
                            value.push('`');
                            self.pos += 1;
                        }
                        Some(other) => {
                            let end = self.pos + other.len_utf8();
                            return Err(Diagnostic::new(
                                DiagnosticKind::InvalidEscape,
                                format!("invalid identifier escape '\\{other}'"),
                                Span::new(escape_start, end),
                            ));
                        }
                        None => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::UnterminatedIdentifier,
                                "unterminated backtick identifier",
                                Span::new(start, self.input.len()),
                            ));
                        }
                    }
                }
                _ => {
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(Diagnostic::new(
            DiagnosticKind::UnterminatedIdentifier,
            "unterminated backtick identifier",
            Span::new(start, self.input.len()),
        ))
    }

    fn lex_number_or_timestamp(&mut self) -> Result<Tok, Diagnostic> {
        let start = self.pos;
        let mut digits = 0usize;
        let mut prefix_end = start;
        for (offset, ch) in self.input[start..].char_indices() {
            if ch.is_ascii_digit() {
                digits += 1;
                prefix_end = start + offset + 1;
            } else {
                break;
            }
        }
        if digits == 4 && self.input[prefix_end..].starts_with('-') {
            return self.lex_timestamp();
        }
        self.lex_number()
    }

    fn lex_timestamp(&mut self) -> Result<Tok, Diagnostic> {
        let start = self.pos;
        let mut end = start;
        for (offset, ch) in self.input[start..].char_indices() {
            let is_ts_char = ch.is_ascii_alphanumeric() || matches!(ch, '-' | ':' | '+' | '.');
            if !is_ts_char {
                break;
            }
            end = start + offset + ch.len_utf8();
        }
        if end == start {
            return Err(Diagnostic::new(
                DiagnosticKind::InvalidTimestamp,
                "invalid timestamp literal",
                Span::new(start, start + 1),
            ));
        }
        self.pos = end;
        let raw = &self.input[start..end];
        let literal = TimestampLiteral::parse(raw).map_err(|msg| {
            Diagnostic::new(DiagnosticKind::InvalidTimestamp, msg, Span::new(start, end))
        })?;
        Ok(Tok {
            kind: TokenKind::Timestamp(literal),
            start,
            end,
        })
    }

    fn lex_number(&mut self) -> Result<Tok, Diagnostic> {
        let start = self.pos;
        let negative = self.peek_char() == Some('-');
        if negative {
            self.pos += 1;
        }
        let int_start = self.pos;
        while self.peek_char().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == int_start {
            return Err(Diagnostic::new(
                DiagnosticKind::InvalidNumber,
                "invalid number literal",
                Span::new(start, self.pos.max(start + 1)),
            ));
        }
        let mut is_float = false;
        if self.peek_char() == Some('.') {
            let dot_pos = self.pos;
            self.pos += 1;
            let frac_start = self.pos;
            while self.peek_char().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(Diagnostic::new(
                    DiagnosticKind::InvalidNumber,
                    "float literal requires digits after the decimal point",
                    Span::new(start, self.pos.max(dot_pos + 1)),
                ));
            }
            is_float = true;
            if matches!(self.peek_char(), Some('e') | Some('E')) {
                self.pos += 1;
                if matches!(self.peek_char(), Some('+') | Some('-')) {
                    self.pos += 1;
                }
                let exp_start = self.pos;
                while self.peek_char().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.pos == exp_start {
                    return Err(Diagnostic::new(
                        DiagnosticKind::InvalidNumber,
                        "float exponent requires digits",
                        Span::new(start, self.pos),
                    ));
                }
            }
        }
        if self
            .peek_char()
            .is_some_and(|c| is_ident_start(c) || c == '.')
        {
            while self
                .peek_char()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
            {
                self.pos += 1;
            }
            return Err(Diagnostic::new(
                DiagnosticKind::InvalidNumber,
                "malformed number literal",
                Span::new(start, self.pos),
            ));
        }
        let end = self.pos;
        let raw = &self.input[start..end];
        if is_float {
            let value = raw.parse::<f64>().map_err(|_| {
                Diagnostic::new(
                    DiagnosticKind::InvalidNumber,
                    "invalid float literal",
                    Span::new(start, end),
                )
            })?;
            if !value.is_finite() {
                return Err(Diagnostic::new(
                    DiagnosticKind::InvalidNumber,
                    "float literal is out of range",
                    Span::new(start, end),
                ));
            }
            Ok(Tok {
                kind: TokenKind::Float(value),
                start,
                end,
            })
        } else {
            let value = raw.parse::<i64>().map_err(|_| {
                Diagnostic::new(
                    DiagnosticKind::InvalidNumber,
                    "integer literal is out of range or malformed",
                    Span::new(start, end),
                )
            })?;
            Ok(Tok {
                kind: TokenKind::Int(value),
                start,
                end,
            })
        }
    }
}

fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

fn is_ident_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}
