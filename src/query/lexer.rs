//! Splits SQL text into tokens.

use serde_json::Value;

use crate::VathiDbError;

/// One piece of SQL text.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Token {
    /// A name or keyword; keywords are matched without case.
    Word(String),
    /// A `"quoted"` name, never a keyword.
    Name(String),
    Text(String),
    Number(Value),
    Symbol(&'static str),
}

/// Symbols, longest first.
const SYMBOLS: [&str; 11] = ["<=", ">=", "!=", "<>", "=", "<", ">", ",", "(", ")", "*"];

pub(super) fn bad(why: &str) -> VathiDbError {
    VathiDbError::InvalidQuery(why.to_owned())
}

pub(super) fn tokenize(sql: &str) -> Result<Vec<Token>, VathiDbError> {
    let mut out = Vec::new();
    let mut rest = sql.trim_start();
    while let Some(c) = rest.chars().next() {
        let (token, len) = if c == '\'' || c == '"' {
            quoted(rest, c)?
        } else if c.is_ascii_digit()
            || (c == '-' && rest[1..].starts_with(|d: char| d.is_ascii_digit()))
        {
            let len = rest[1..]
                .find(|d: char| !(d.is_ascii_alphanumeric() || matches!(d, '.' | '+' | '-')))
                .map_or(rest.len(), |i| i + 1);
            let n = serde_json::from_str::<Value>(&rest[..len])
                .ok()
                .filter(Value::is_number);
            (
                Token::Number(n.ok_or_else(|| bad(&format!("bad number {}", &rest[..len])))?),
                len,
            )
        } else if c.is_alphanumeric() || c == '_' {
            let len = rest
                .find(|d: char| !(d.is_alphanumeric() || matches!(d, '_' | '.')))
                .unwrap_or(rest.len());
            (Token::Word(rest[..len].to_owned()), len)
        } else {
            let s = SYMBOLS
                .iter()
                .find(|s| rest.starts_with(**s))
                .ok_or_else(|| bad(&format!("unexpected character {c:?}")))?;
            (Token::Symbol(s), s.len())
        };
        out.push(token);
        rest = rest[len..].trim_start();
    }
    Ok(out)
}

/// A `'text'` or `"name"` at the start of `s`; a doubled quote stands for one.
fn quoted(s: &str, q: char) -> Result<(Token, usize), VathiDbError> {
    let mut text = String::new();
    let mut chars = s.char_indices().skip(1).peekable();
    while let Some((i, c)) = chars.next() {
        if c != q {
            text.push(c);
        } else if chars.peek().is_some_and(|&(_, n)| n == q) {
            text.push(q);
            chars.next();
        } else {
            let token = if q == '\'' {
                Token::Text(text)
            } else {
                Token::Name(text)
            };
            return Ok((token, i + 1));
        }
    }
    Err(bad("unclosed quote"))
}
