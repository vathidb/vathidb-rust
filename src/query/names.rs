//! Checks on the field names a query uses and the names it gives its output.

use super::Query;
use crate::VathiDbError;

impl Query {
    /// Refuses two output fields with the same name, or one named like a part of another (`a`
    /// and `a.b`), as one would silently replace the other.
    pub(crate) fn check_output_names(&self) -> Result<(), crate::VathiDbError> {
        let names: Vec<&String> = self
            .group_by
            .iter()
            .chain(self.aggregates.iter().map(|a| &a.name))
            .collect();
        let within = |a: &str, b: &str| a == b || b.starts_with(&format!("{a}."));
        for (i, a) in names.iter().enumerate() {
            if let Some(b) = names[i + 1..].iter().find(|b| within(a, b) || within(b, a)) {
                return Err(super::lexer::bad(&format!(
                    "the output fields {a} and {b} clash; rename one with AS"
                )));
            }
        }
        Ok(())
    }

    /// Every field path the query reads: filters, sorting, chosen fields, groups and aggregates.
    pub(crate) fn paths(&self) -> Vec<String> {
        let found = std::cell::RefCell::new(Vec::new());
        let note = |p: String| {
            found.borrow_mut().push(p.clone());
            p
        };
        for f in &self.filters {
            let _ = f.clone().map_paths(&note);
        }
        let mut found = found.into_inner();
        found.extend(self.sort.iter().map(|(p, _)| p.clone()));
        found.extend(self.fields.iter().flatten().cloned());
        found.extend(self.group_by.iter().cloned());
        found.extend(self.aggregates.iter().filter_map(|a| a.path.clone()));
        found
    }

    /// `path` without this query's name or collection in front.
    pub(crate) fn plain_path<'a>(&self, path: &'a str) -> &'a str {
        let strip = |n: &str| path.strip_prefix(n).and_then(|r| r.strip_prefix('.'));
        strip(&self.name)
            .or_else(|| strip(&self.collection))
            .unwrap_or(path)
    }

    /// In a joined query every field must start with a name given in FROM or JOIN: any other
    /// path finds nothing, so a field written without its table would quietly match no row.
    pub(crate) fn check_joined_paths(&self) -> Result<(), VathiDbError> {
        if self.joins.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = std::iter::once(self.name.as_str())
            .chain(self.joins.iter().map(|j| j.name.as_str()))
            .collect();
        let outputs: Vec<&String> = self.aggregates.iter().map(|a| &a.name).collect();
        let named = |p: &String| {
            outputs.contains(&p) || names.iter().any(|n| p.starts_with(&format!("{n}.")))
        };
        match self.paths().into_iter().find(|p| !named(p)) {
            Some(p) => Err(super::lexer::bad(&format!(
                "{p} names none of {}; use a name given in FROM",
                names.join(", ")
            ))),
            None => Ok(()),
        }
    }
}
