//! Grouping rows and summing them up: `COUNT`, `SUM`, `AVG`, `MIN` and `MAX`.

use std::collections::BTreeMap;

use serde_json::{Map, Number, Value};

use super::filter::{field, sort_order};
use super::{Row, insert};

/// What an aggregate computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Func {
    /// Rows, or with a field, rows where it is set and not null.
    Count,
    /// Sum of the numbers.
    Sum,
    /// Mean of the numbers.
    Avg,
    /// Smallest value, ordered as in sorting.
    Min,
    /// Largest value, ordered as in sorting.
    Max,
}

/// One aggregate column: a function over a field (`None` for `COUNT(*)`), named `name`.
#[derive(Debug, Clone, PartialEq)]
pub struct Aggregate {
    /// The function.
    pub func: Func,
    /// The field it reads, if any.
    pub path: Option<String>,
    /// The output field's name.
    pub name: String,
}

impl Aggregate {
    /// An aggregate named after its function and field, such as `count` or `avg_age`.
    pub fn new(func: Func, path: Option<&str>) -> Self {
        let f = format!("{func:?}").to_lowercase();
        let name = match path {
            None => f,
            Some(p) => format!("{f}_{}", p.replace('.', "_")),
        };
        Aggregate {
            func,
            path: path.map(str::to_owned),
            name,
        }
    }

    /// The same aggregate under another output name.
    pub fn named(mut self, name: &str) -> Self {
        self.name = name.to_owned();
        self
    }

    fn compute(&self, docs: &[&Value]) -> Value {
        let values: Vec<&Value> = match &self.path {
            None => docs.to_vec(),
            Some(p) => docs
                .iter()
                .filter_map(|d| field(d, p))
                .filter(|v| !v.is_null())
                .collect(),
        };
        let numbers = || values.iter().filter_map(|v| v.as_number());
        let pick = |desc: bool| {
            values
                .iter()
                .copied()
                .min_by(|a, b| sort_order(Some(a), Some(b), desc))
                .cloned()
                .unwrap_or(Value::Null)
        };
        match self.func {
            Func::Count => Value::from(values.len()),
            // Like AVG, MIN and MAX, the sum of no numbers is null.
            Func::Sum if numbers().next().is_none() => Value::Null,
            Func::Sum => sum(numbers()),
            Func::Avg => {
                let n: Vec<f64> = numbers().filter_map(Number::as_f64).collect();
                let mean = n.iter().sum::<f64>() / n.len() as f64;
                Number::from_f64(mean).map_or(Value::Null, Value::Number)
            }
            Func::Min => pick(false),
            Func::Max => pick(true),
        }
    }
}

/// Exact for whole numbers while the total fits in an i64, whatever the order, otherwise a float.
fn sum<'a>(numbers: impl Iterator<Item = &'a Number> + Clone) -> Value {
    let exact = numbers
        .clone()
        .try_fold(0i128, |acc, n| acc.checked_add(i128::from(n.as_i64()?)))
        .and_then(|total| i64::try_from(total).ok());
    match exact {
        Some(total) => Value::from(total),
        None => {
            let total = numbers.filter_map(Number::as_f64).sum::<f64>();
            Number::from_f64(total).map_or(Value::Null, Value::Number)
        }
    }
}

/// Rows grouped on the values at `by` (one group for all rows when empty, even
/// with no rows), each summed up into one row of the `by` fields and the aggregates.
/// A group's key is its `by` values as JSON, numbers by value, joined by tabs.
pub fn group(rows: Vec<Row>, by: &[String], aggregates: &[Aggregate]) -> Vec<Row> {
    let mut groups: BTreeMap<String, (Vec<Option<Value>>, Vec<Value>)> = BTreeMap::new();
    if by.is_empty() {
        groups.insert(String::new(), (Vec::new(), Vec::new()));
    }
    for row in rows {
        let values: Vec<Option<Value>> = by.iter().map(|p| field(&row.doc, p).cloned()).collect();
        let key = values
            .iter()
            .map(|v| match v {
                Some(Value::Number(n)) => super::number::key(n).unwrap_or_else(|| n.to_string()),
                Some(v) => v.to_string(),
                None => "null".into(),
            })
            .collect::<Vec<_>>()
            .join("\t");
        let entry = groups.entry(key).or_insert_with(|| (values, Vec::new()));
        entry.1.push(row.doc);
    }
    groups
        .into_iter()
        .map(|(key, (values, docs))| {
            let mut doc = Value::Object(Map::new());
            for (p, v) in by.iter().zip(values) {
                insert(&mut doc, p, v.unwrap_or(Value::Null));
            }
            let docs: Vec<&Value> = docs.iter().collect();
            for a in aggregates {
                insert(&mut doc, &a.name, a.compute(&docs));
            }
            Row { key, doc }
        })
        .collect()
}
