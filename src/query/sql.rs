//! A small SQL subset: `SELECT * | a, b.c, COUNT(*), AVG(age) AS mean
//! FROM people [AS p] [[LEFT] JOIN orders [AS o] ON p._key = o.person] [WHERE ...] [GROUP BY a, ...] [ORDER BY a [ASC|DESC], ...] [LIMIT n] [OFFSET n]`.
//! Conditions: `= != <> < <= > >=`, `LIKE 'prefix%'`, `AND`, `OR`, `NOT` and parentheses.

use serde_json::Value;

use super::lexer::{Token, bad, tokenize};
use super::{Aggregate, Filter, Func, Order, Query};
use crate::VathiDbError;

/// Parse SQL into a query.
pub fn parse(sql: &str) -> Result<Query, VathiDbError> {
    let mut p = Parser {
        tokens: tokenize(sql)?,
        at: 0,
        depth: 0,
    };
    let q = p.select()?.unqualified();
    q.check_output_names()?;
    match p.peek() {
        None => Ok(q),
        Some(t) => Err(bad(&format!("unexpected {t:?} at the end"))),
    }
}

pub(super) struct Parser {
    pub(super) tokens: Vec<Token>,
    pub(super) at: usize,
    /// Conditions open around the one being read, bounded so deep text can't overflow the stack.
    pub(super) depth: usize,
}

/// Deepest nesting of parentheses and NOT a condition may have.
const MAX_DEPTH: usize = 64;

impl Parser {
    pub(super) fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn next(&mut self) -> Result<Token, VathiDbError> {
        let t = self
            .peek()
            .cloned()
            .ok_or_else(|| bad("query ends too early"))?;
        self.at += 1;
        Ok(t)
    }

    /// Take the keyword `kw` if it comes next.
    pub(super) fn keyword(&mut self, kw: &str) -> bool {
        let hit = matches!(self.peek(), Some(Token::Word(w)) if w.eq_ignore_ascii_case(kw));
        self.at += usize::from(hit);
        hit
    }

    pub(super) fn expect(&mut self, kw: &str) -> Result<(), VathiDbError> {
        match self.keyword(kw) {
            true => Ok(()),
            false => Err(bad(&format!("expected {kw}"))),
        }
    }

    pub(super) fn symbol(&mut self, s: &str) -> bool {
        let hit = matches!(self.peek(), Some(Token::Symbol(x)) if *x == s);
        self.at += usize::from(hit);
        hit
    }

    /// A field path or collection name.
    pub(super) fn name(&mut self) -> Result<String, VathiDbError> {
        match self.next()? {
            Token::Word(w) | Token::Name(w) => Ok(w),
            t => Err(bad(&format!("expected a name, found {t:?}"))),
        }
    }

    fn number(&mut self) -> Result<usize, VathiDbError> {
        match self.next()? {
            Token::Number(n) => n
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| bad("expected a whole number")),
            t => Err(bad(&format!("expected a number, found {t:?}"))),
        }
    }

    fn select(&mut self) -> Result<Query, VathiDbError> {
        self.expect("SELECT")?;
        let mut fields = Vec::new();
        let mut aggregates = Vec::new();
        let star = self.symbol("*");
        if !star {
            loop {
                match self.aggregate()? {
                    Some(a) => aggregates.push(a),
                    None => fields.push(self.name()?),
                }
                if !self.symbol(",") {
                    break;
                }
            }
        }
        self.expect("FROM")?;
        let mut q = self.from()?;
        if self.keyword("WHERE") {
            // Each part of a top-level AND is its own filter, so a field index can serve it.
            q = match self.or()? {
                Filter::All(parts) => parts.into_iter().fold(q, Query::filter),
                one => q.filter(one),
            };
        }
        let mut by = Vec::new();
        if self.keyword("GROUP") {
            self.expect("BY")?;
            by = self.names()?;
        }
        if by.is_empty() && aggregates.is_empty() {
            if !fields.is_empty() {
                q = q.select(&fields.iter().map(String::as_str).collect::<Vec<_>>());
            }
        } else if star {
            return Err(bad("SELECT * can't be grouped"));
        } else if let Some(f) = fields.iter().find(|f| {
            let plain = |p: &str| q.plain_path(p).to_owned();
            !by.iter().any(|b| plain(b) == plain(f))
        }) {
            return Err(bad(&format!("{f} must be in GROUP BY")));
        } else {
            q = q.group_by(&by.iter().map(String::as_str).collect::<Vec<_>>());
            q = aggregates.into_iter().fold(q, Query::aggregate);
        }
        if self.keyword("ORDER") {
            self.expect("BY")?;
            loop {
                let path = self.name()?;
                let order = match self.keyword("DESC") {
                    true => Order::Descending,
                    false => {
                        self.keyword("ASC");
                        Order::Ascending
                    }
                };
                q = q.sort(&path, order);
                if !self.symbol(",") {
                    break;
                }
            }
        }
        if self.keyword("LIMIT") {
            q = q.limit(self.number()?);
        }
        if self.keyword("OFFSET") {
            q = q.skip(self.number()?);
        }
        Ok(q)
    }

    /// Names separated by commas.
    fn names(&mut self) -> Result<Vec<String>, VathiDbError> {
        let mut out = vec![self.name()?];
        while self.symbol(",") {
            out.push(self.name()?);
        }
        Ok(out)
    }

    /// `COUNT(*)`, `SUM(a.b)` and so on, with an optional `AS name`, if one comes next.
    fn aggregate(&mut self) -> Result<Option<Aggregate>, VathiDbError> {
        let func = match (self.peek(), self.tokens.get(self.at + 1)) {
            (Some(Token::Word(w)), Some(Token::Symbol("("))) => {
                match w.to_ascii_uppercase().as_str() {
                    "COUNT" => Func::Count,
                    "SUM" => Func::Sum,
                    "AVG" => Func::Avg,
                    "MIN" => Func::Min,
                    "MAX" => Func::Max,
                    _ => return Err(bad(&format!("unknown function {w}"))),
                }
            }
            _ => return Ok(None),
        };
        self.at += 2;
        let path = match func == Func::Count && self.symbol("*") {
            true => None,
            false => Some(self.name()?),
        };
        if !self.symbol(")") {
            return Err(bad("expected )"));
        }
        let a = Aggregate::new(func, path.as_deref());
        Ok(Some(match self.keyword("AS") {
            true => a.named(&self.name()?),
            false => a,
        }))
    }

    fn or(&mut self) -> Result<Filter, VathiDbError> {
        let mut any = vec![self.and()?];
        while self.keyword("OR") {
            any.push(self.and()?);
        }
        Ok(if any.len() == 1 {
            any.remove(0)
        } else {
            Filter::Any(any)
        })
    }

    fn and(&mut self) -> Result<Filter, VathiDbError> {
        let mut all = vec![self.not()?];
        while self.keyword("AND") {
            all.push(self.not()?);
        }
        Ok(if all.len() == 1 {
            all.remove(0)
        } else {
            Filter::All(all)
        })
    }

    fn not(&mut self) -> Result<Filter, VathiDbError> {
        if self.depth >= MAX_DEPTH {
            return Err(bad(&format!(
                "conditions nest deeper than {MAX_DEPTH} levels"
            )));
        }
        self.depth += 1;
        let f = self.nested();
        self.depth -= 1;
        f
    }

    fn nested(&mut self) -> Result<Filter, VathiDbError> {
        if self.keyword("NOT") {
            return Ok(Filter::Not(Box::new(self.not()?)));
        }
        if self.symbol("(") {
            let f = self.or()?;
            return match self.symbol(")") {
                true => Ok(f),
                false => Err(bad("expected )")),
            };
        }
        self.condition()
    }

    fn condition(&mut self) -> Result<Filter, VathiDbError> {
        let path = self.name()?;
        if self.keyword("LIKE") {
            let Token::Text(pattern) = self.next()? else {
                return Err(bad("LIKE needs a 'text%' pattern"));
            };
            return match pattern.strip_suffix('%') {
                Some(p) if !p.contains(['%', '_']) => Ok(Filter::StartsWith(path, p.to_owned())),
                _ => Err(bad("only LIKE 'prefix%' is supported")),
            };
        }
        let op = match self.next()? {
            Token::Symbol(s) => s,
            t => return Err(bad(&format!("expected a comparison, found {t:?}"))),
        };
        let v = self.literal()?;
        Ok(match op {
            "=" => Filter::Eq(path, v),
            "!=" | "<>" => Filter::Ne(path, v),
            "<" => Filter::Lt(path, v),
            "<=" => Filter::Lte(path, v),
            ">" => Filter::Gt(path, v),
            ">=" => Filter::Gte(path, v),
            other => return Err(bad(&format!("{other} is not a comparison"))),
        })
    }

    fn literal(&mut self) -> Result<Value, VathiDbError> {
        Ok(match self.next()? {
            Token::Text(s) => Value::String(s),
            Token::Number(n) => n,
            Token::Word(w) if w.eq_ignore_ascii_case("true") => Value::Bool(true),
            Token::Word(w) if w.eq_ignore_ascii_case("false") => Value::Bool(false),
            Token::Word(w) if w.eq_ignore_ascii_case("null") => Value::Null,
            t => return Err(bad(&format!("expected a value, found {t:?}"))),
        })
    }
}
