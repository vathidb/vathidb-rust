//! The `FROM` clause: a collection, an optional name for it, then joins.

use super::lexer::{Token, bad};
use super::sql::Parser;
use super::{Join, Query};
use crate::VathiDbError;

/// Words that end a `FROM` item, so they are never taken as its name.
const CLAUSES: [&str; 17] = [
    "WHERE", "GROUP", "ORDER", "LIMIT", "OFFSET", "JOIN", "LEFT", "INNER", "ON", "RIGHT", "FULL",
    "CROSS", "NATURAL", "OUTER", "HAVING", "UNION", "SELECT",
];

/// Joins that are not supported, so they are refused instead of read as a name.
const UNSUPPORTED: [&str; 4] = ["RIGHT", "FULL", "CROSS", "NATURAL"];

impl Parser {
    /// `people [AS p] [[INNER | LEFT [OUTER]] JOIN orders [AS o] ON p._key = o.person] ...`.
    pub(super) fn from(&mut self) -> Result<Query, VathiDbError> {
        let (collection, name) = self.item()?;
        let mut q = Query::new(&collection).named(&name);
        let mut names = vec![name];
        loop {
            if let Some(kind) = UNSUPPORTED.into_iter().find(|k| self.keyword(k)) {
                return Err(bad(&format!(
                    "{kind} JOIN is not supported; use JOIN or LEFT JOIN"
                )));
            }
            let left_join = self.keyword("LEFT");
            let inner = !left_join && self.keyword("INNER");
            if left_join {
                self.keyword("OUTER");
            }
            if !(left_join || inner || self.keyword("JOIN")) {
                return Ok(q);
            }
            if left_join || inner {
                self.expect("JOIN")?;
            }
            let (collection, name) = self.item()?;
            // A dot in a name would split a path such as `hr.people._key` in the wrong place.
            if let Some(dotted) = [&names[0], &name].into_iter().find(|n| n.contains('.')) {
                return Err(bad(&format!("to join {dotted}, name it with AS")));
            }
            if names.contains(&name) {
                return Err(bad(&format!("{name} is joined twice; name it with AS")));
            }
            self.expect("ON")?;
            let a = self.name()?;
            if !self.symbol("=") {
                return Err(bad("JOIN ... ON needs a = b"));
            }
            let b = self.name()?;
            let prefix = format!("{name}.");
            let (left, right) = match (a.strip_prefix(&prefix), b.strip_prefix(&prefix)) {
                (None, Some(r)) => (a.clone(), r.to_owned()),
                (Some(r), None) => (b.clone(), r.to_owned()),
                _ => {
                    return Err(bad(&format!(
                        "ON must compare one field of {name} with another"
                    )));
                }
            };
            if !names.iter().any(|n| left.starts_with(&format!("{n}."))) {
                return Err(bad(&format!(
                    "{left} names none of {}; use a name given in FROM",
                    names.join(", ")
                )));
            }
            let j = match left_join {
                true => Join::left(&collection, &left, &right),
                false => Join::inner(&collection, &left, &right),
            };
            q = q.join(j.named(&name));
            names.push(name);
        }
    }

    /// A collection and the name its documents go under.
    fn item(&mut self) -> Result<(String, String), VathiDbError> {
        let collection = self.name()?;
        let named = self.keyword("AS")
            || matches!(self.peek(), Some(Token::Word(w)) if !CLAUSES.iter().any(|c| w.eq_ignore_ascii_case(c)))
            || matches!(self.peek(), Some(Token::Name(_)));
        let name = match named {
            true => self.name()?,
            false => collection.clone(),
        };
        Ok((collection, name))
    }
}
