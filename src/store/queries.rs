//! Running queries, and the field indexes that speed them up.

use serde_json::Value;

use super::Store;
use super::snapshot::Snapshot;
use crate::VathiDbError;
use crate::query::{Filter, Hit, Query, Row, join, wrap};

impl Store {
    /// Run a query over the JSON documents as they are now.
    pub fn find(&self, query: &Query) -> Result<Vec<Row>, VathiDbError> {
        self.snapshot().find(query)
    }

    /// Run a query written in the SQL subset of `Query::sql`, such as
    /// `SELECT name FROM people WHERE age >= 30 ORDER BY age DESC LIMIT 10`.
    pub fn sql(&self, text: &str) -> Result<Vec<Row>, VathiDbError> {
        self.find(&Query::sql(text)?)
    }

    /// Index `collection` on the JSON field at `path` (such as `age` or `city.name`), so
    /// queries comparing it read only the matching documents. Indexes live in memory: create
    /// them again after each open. Creating one that exists does nothing.
    pub fn create_index(&mut self, collection: &str, path: &str) -> Result<(), VathiDbError> {
        if !self.docs.has_field_index(collection, path) {
            let docs = self.live_json(collection)?;
            self.docs_mut().add_field_index(collection, path, &docs);
        }
        Ok(())
    }

    /// Index the words of the text field at `path`, for `search`. Words are split at spaces and
    /// punctuation and compared without case. Like field indexes, text indexes live
    /// in memory and are created again after each open.
    pub fn create_text_index(&mut self, collection: &str, path: &str) -> Result<(), VathiDbError> {
        if !self.docs.has_text_index(collection, path) {
            let docs = self.live_json(collection)?;
            self.docs_mut().add_text_index(collection, path, &docs);
        }
        Ok(())
    }

    /// Documents whose text at `path` holds any word of `text`, most relevant first (BM25),
    /// at most `limit` of them. Needs `create_text_index` on that field.
    pub fn search(
        &self,
        collection: &str,
        path: &str,
        text: &str,
        limit: usize,
    ) -> Result<Vec<Hit>, VathiDbError> {
        let hits =
            self.docs
                .search(collection, path, text)
                .ok_or_else(|| VathiDbError::NoTextIndex {
                    collection: collection.into(),
                    path: path.into(),
                })?;
        hits.into_iter()
            .take(limit)
            .map(|(key, score)| {
                let body = self.get_doc(collection, &key)?;
                let doc = serde_json::from_slice(&body)?;
                Ok(Hit { key, score, doc })
            })
            .collect()
    }

    /// Record id and parsed body of every live JSON document in `collection`.
    fn live_json(&self, collection: &str) -> Result<Vec<(u64, Value)>, VathiDbError> {
        let mut docs = Vec::new();
        for key in self.docs.keys(collection) {
            let Some(id) = self.docs.latest(collection, &key) else {
                continue;
            };
            if let Ok(doc) = serde_json::from_slice::<Value>(&self.doc_body(id)?) {
                docs.push((id, doc));
            }
        }
        Ok(docs)
    }
}

impl Snapshot<'_> {
    /// `Store::sql`, on this view.
    pub fn sql(&self, text: &str) -> Result<Vec<Row>, VathiDbError> {
        self.find(&Query::sql(text)?)
    }

    /// Run a query over the JSON documents in this view.
    pub fn find(&self, query: &Query) -> Result<Vec<Row>, VathiDbError> {
        query.check_output_names()?;
        query.check_joined_paths()?;
        let keyed = query.paths().iter().any(|p| p == "_key");
        // A query names its collection only to refer to it, so a named one reads like a join.
        let rows = match query.joins() {
            // `_key` is the document's key, as it is with a short name or a join.
            [] if query.name() == query.collection() && keyed => {
                let rows = self.json_rows(query.collection(), None, &|_| true)?;
                let mut rows: Vec<Row> = rows.into_iter().map(with_key).collect();
                rows.retain(|r| query.matches(&r.doc));
                rows
            }
            [] if query.name() == query.collection() => self.matching(query, query.filters())?,
            // A short name alone: its filters, without the name, can still use a field index.
            [] => {
                let prefix = format!("{}.", query.name());
                let plain: Vec<Filter> = query
                    .filters()
                    .iter()
                    .filter_map(|f| unnamed(f, &prefix))
                    .collect();
                let rows = self.matching(&Query::new(query.collection()), &plain)?;
                let mut rows: Vec<Row> = rows.into_iter().map(|r| wrap(query.name(), r)).collect();
                rows.retain(|r| query.matches(&r.doc));
                rows
            }
            joins => {
                let base = self.json_rows(query.collection(), None, &|_| true)?;
                let mut rows: Vec<Row> = base.into_iter().map(|r| wrap(query.name(), r)).collect();
                for j in joins {
                    rows = join(rows, self.json_rows(&j.collection, None, &|_| true)?, j);
                }
                rows.retain(|r| query.matches(&r.doc));
                rows
            }
        };
        Ok(query.finish(rows))
    }

    /// The documents of a query without joins that pass its filters, in key order; `filters`
    /// pick the field index to use.
    fn matching(&self, query: &Query, filters: &[Filter]) -> Result<Vec<Row>, VathiDbError> {
        let docs = self.view.docs;
        // Field indexes follow the newest version, so only a view of now can use them.
        let indexed = (self.len == self.view.records.len() as u64)
            .then(|| docs.candidates(query.collection(), filters))
            .flatten();
        self.json_rows(query.collection(), indexed, &|doc| query.matches(doc))
    }

    /// The JSON documents of `collection` (only `keys`, if given) that `keep` accepts, in key
    /// order; the others are dropped as they are read, so they are never all in memory.
    fn json_rows(
        &self,
        collection: &str,
        keys: Option<Vec<String>>,
        keep: &dyn Fn(&Value) -> bool,
    ) -> Result<Vec<Row>, VathiDbError> {
        let mut rows = Vec::new();
        for key in keys.unwrap_or_else(|| self.keys(collection)) {
            let body = self.get_doc(collection, &key)?;
            // A document that is not JSON can't match a field condition.
            if let Ok(doc) = serde_json::from_slice::<Value>(&body)
                && keep(&doc)
            {
                rows.push(Row { key, doc });
            }
        }
        Ok(rows)
    }
}

/// `filter` on a field written as `<name>.<field>`, with the name taken off; `None` for a
/// filter an index can't use or on another name.
fn unnamed(filter: &Filter, prefix: &str) -> Option<Filter> {
    let field = |p: &str| p.strip_prefix(prefix).map(str::to_owned);
    Some(match filter {
        Filter::Eq(p, v) => Filter::Eq(field(p)?, v.clone()),
        Filter::Lt(p, v) => Filter::Lt(field(p)?, v.clone()),
        Filter::Lte(p, v) => Filter::Lte(field(p)?, v.clone()),
        Filter::Gt(p, v) => Filter::Gt(field(p)?, v.clone()),
        Filter::Gte(p, v) => Filter::Gte(field(p)?, v.clone()),
        Filter::StartsWith(p, t) => Filter::StartsWith(field(p)?, t.clone()),
        _ => return None,
    })
}

/// `row` with its key at `_key` in the document.
fn with_key(mut row: Row) -> Row {
    if let serde_json::Value::Object(m) = &mut row.doc {
        m.insert("_key".into(), serde_json::Value::String(row.key.clone()));
    }
    row
}
