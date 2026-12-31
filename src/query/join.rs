//! Joining the rows of a query with the documents of another collection on equal fields.

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::Row;
use super::filter::field;

/// Join a collection's documents to each row where the row's field equals the document's.
#[derive(Debug, Clone, PartialEq)]
pub struct Join {
    /// The collection joined in.
    pub collection: String,
    /// Where its documents go in each row; the collection name unless renamed.
    pub name: String,
    /// The row field compared, such as `people._key`.
    pub left: String,
    /// The joined document's field compared, such as `person`.
    pub right: String,
    /// Keep rows with no match, with `null` in place of the document (a left join).
    pub keep_unmatched: bool,
}

impl Join {
    /// Rows meeting a document of `collection` whose `right` equals the row's `left`; rows
    /// with no match are dropped. Each document's key is at `_key`.
    pub fn inner(collection: &str, left: &str, right: &str) -> Self {
        Join {
            collection: collection.to_owned(),
            name: collection.to_owned(),
            left: left.to_owned(),
            right: right.to_owned(),
            keep_unmatched: false,
        }
    }

    /// As `inner`, but rows with no match stay, with `null` for the document.
    pub fn left(collection: &str, left: &str, right: &str) -> Self {
        Join {
            keep_unmatched: true,
            ..Join::inner(collection, left, right)
        }
    }

    /// Put the joined documents under another name.
    pub fn named(mut self, name: &str) -> Self {
        self.name = name.to_owned();
        self
    }
}

/// A document with its key at `_key`, when it is an object.
fn with_key(key: &str, mut doc: Value) -> Value {
    if let Value::Object(m) = &mut doc {
        m.insert("_key".into(), Value::String(key.to_owned()));
    }
    doc
}

/// A row holding one document under `name`.
pub(crate) fn wrap(name: &str, row: Row) -> Row {
    let mut m = Map::new();
    m.insert(name.to_owned(), with_key(&row.key, row.doc));
    Row {
        key: row.key,
        doc: Value::Object(m),
    }
}

/// What equal values share: numbers compare by value, so 1 meets 1.0; null meets nothing.
fn match_key(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Number(n) => Some(format!("n{}", super::number::key(n)?)),
        other => Some(other.to_string()),
    }
}

/// Join `docs` (key, document) of `j.collection` into `rows`, keeping row order and, within
/// a row, key order. A row's key gains the joined document's key after a tab.
pub(crate) fn join(rows: Vec<Row>, docs: Vec<Row>, j: &Join) -> Vec<Row> {
    let mut by_value: HashMap<String, Vec<Row>> = HashMap::new();
    for d in docs {
        // The key is part of the document for the comparison, so `ON a.x = b._key` matches.
        let d = Row {
            doc: with_key(&d.key, d.doc),
            key: d.key,
        };
        if let Some(k) = field(&d.doc, &j.right).and_then(match_key) {
            by_value.entry(k).or_default().push(d);
        }
    }
    let mut out = Vec::new();
    for row in rows {
        let found = field(&row.doc, &j.left)
            .and_then(match_key)
            .and_then(|k| by_value.get(&k));
        let matches: Vec<(&str, Value)> = match found {
            Some(ds) => ds.iter().map(|d| (d.key.as_str(), d.doc.clone())).collect(),
            None if j.keep_unmatched => vec![("", Value::Null)],
            None => continue,
        };
        for (key, doc) in matches {
            let mut joined = row.doc.clone();
            if let Value::Object(m) = &mut joined {
                m.insert(j.name.clone(), doc);
            }
            out.push(Row {
                key: format!("{}\t{key}", row.key),
                doc: joined,
            });
        }
    }
    out
}
