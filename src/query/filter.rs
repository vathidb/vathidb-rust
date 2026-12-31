//! Conditions on the fields of a JSON document.

use std::cmp::Ordering;

use serde_json::Value;

/// A condition a document must meet to be returned.
#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    /// The field equals the value.
    Eq(String, Value),
    /// The field is missing or differs from the value.
    Ne(String, Value),
    /// The field is less than the value (numbers or strings).
    Lt(String, Value),
    /// The field is at most the value.
    Lte(String, Value),
    /// The field is greater than the value.
    Gt(String, Value),
    /// The field is at least the value.
    Gte(String, Value),
    /// The field is a string starting with this text.
    StartsWith(String, String),
    /// The field is present, even if null.
    Exists(String),
    /// Every condition holds.
    All(Vec<Filter>),
    /// At least one condition holds.
    Any(Vec<Filter>),
    /// The condition does not hold.
    Not(Box<Filter>),
}

impl Filter {
    /// The same condition with every field path passed through `f`.
    pub(crate) fn map_paths(self, f: &dyn Fn(String) -> String) -> Filter {
        use Filter::*;
        match self {
            Eq(p, v) => Eq(f(p), v),
            Ne(p, v) => Ne(f(p), v),
            Lt(p, v) => Lt(f(p), v),
            Lte(p, v) => Lte(f(p), v),
            Gt(p, v) => Gt(f(p), v),
            Gte(p, v) => Gte(f(p), v),
            StartsWith(p, s) => StartsWith(f(p), s),
            Exists(p) => Exists(f(p)),
            All(all) => All(all.into_iter().map(|x| x.map_paths(f)).collect()),
            Any(any) => Any(any.into_iter().map(|x| x.map_paths(f)).collect()),
            Not(x) => Not(Box::new(x.map_paths(f))),
        }
    }

    /// Whether `doc` meets this condition.
    pub fn matches(&self, doc: &Value) -> bool {
        let cmp = |path: &str, v: &Value| field(doc, path).and_then(|f| compare(f, v));
        match self {
            Filter::Eq(p, v) => field(doc, p).is_some_and(|f| same(f, v)),
            Filter::Ne(p, v) => !field(doc, p).is_some_and(|f| same(f, v)),
            Filter::Lt(p, v) => cmp(p, v) == Some(Ordering::Less),
            Filter::Lte(p, v) => cmp(p, v).is_some_and(Ordering::is_le),
            Filter::Gt(p, v) => cmp(p, v) == Some(Ordering::Greater),
            Filter::Gte(p, v) => cmp(p, v).is_some_and(Ordering::is_ge),
            Filter::StartsWith(p, s) => field(doc, p)
                .and_then(Value::as_str)
                .is_some_and(|f| f.starts_with(s.as_str())),
            Filter::Exists(p) => field(doc, p).is_some(),
            Filter::All(fs) => fs.iter().all(|f| f.matches(doc)),
            Filter::Any(fs) => fs.iter().any(|f| f.matches(doc)),
            Filter::Not(f) => !f.matches(doc),
        }
    }
}

/// The value at a dot-separated path such as `address.city`; array items by index.
pub fn field<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(doc, |v, part| match v {
        Value::Object(m) => m.get(part),
        Value::Array(a) => a.get(part.parse::<usize>().ok()?),
        _ => None,
    })
}

/// Order two values of the same kind; numbers, strings and booleans only.
pub fn compare(a: &Value, b: &Value) -> Option<Ordering> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => super::number::cmp(x, y),
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// Equal values; numbers compare by value, so 1 equals 1.0.
pub fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => super::number::cmp(x, y) == Some(Ordering::Equal),
        _ => a == b,
    }
}

/// A total order for sorting: values of a kind follow `descending`; kinds come in a fixed
/// order, and missing fields come last either way.
pub fn sort_order(a: Option<&Value>, b: Option<&Value>, descending: bool) -> Ordering {
    let rank = |v: Option<&Value>| match v {
        Some(Value::Number(_)) => 0,
        Some(Value::String(_)) => 1,
        Some(Value::Bool(_)) => 2,
        Some(_) => 3,
        None => 4,
    };
    match (a, b) {
        (Some(x), Some(y)) => match compare(x, y) {
            Some(c) if descending => c.reverse(),
            Some(c) => c,
            None => rank(a).cmp(&rank(b)),
        },
        _ => rank(a).cmp(&rank(b)),
    }
}
