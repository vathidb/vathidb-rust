//! Queries over the JSON documents of one collection: filter, group, sort, pick fields, limit.

mod filter;
mod from;
mod group;
mod join;
mod lexer;
mod names;
mod number;
mod sql;

use serde_json::{Map, Value};

pub use filter::{Filter, field};
pub use group::{Aggregate, Func};
pub use join::Join;
pub(crate) use join::{join, wrap};

/// Sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Smallest first.
    Ascending,
    /// Largest first.
    Descending,
}

/// What to read from a collection. Documents that are not JSON are skipped, as are JSON
/// documents with a number beyond a 64-bit float or nesting deeper than 128 levels.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    collection: String,
    name: String,
    joins: Vec<Join>,
    filters: Vec<Filter>,
    sort: Vec<(String, Order)>,
    fields: Option<Vec<String>>,
    group_by: Vec<String>,
    aggregates: Vec<Aggregate>,
    skip: usize,
    limit: Option<usize>,
}

/// One document a query returned.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// The document's key.
    pub key: String,
    /// The document, or only the chosen fields.
    pub doc: Value,
}

/// One document a full-text search found.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    /// The document's key.
    pub key: String,
    /// BM25 relevance; higher is better.
    pub score: f64,
    /// The whole document.
    pub doc: Value,
}

impl Query {
    /// Every JSON document in `collection`, in key order.
    pub fn new(collection: &str) -> Self {
        Query {
            collection: collection.to_owned(),
            name: collection.to_owned(),
            joins: Vec::new(),
            filters: Vec::new(),
            sort: Vec::new(),
            fields: None,
            group_by: Vec::new(),
            aggregates: Vec::new(),
            skip: 0,
            limit: None,
        }
    }

    /// Parse a small SQL subset: `SELECT * | a, b.c, COUNT(*), AVG(age) AS mean FROM
    /// collection [AS c] [[INNER | LEFT] JOIN other [AS o] ON c.a = o.b] [WHERE ...] [GROUP BY a, ...] [ORDER BY a [ASC | DESC], ...] [LIMIT n]
    /// [OFFSET n]`, where conditions use `= != <> < <= > >=`, `LIKE 'prefix%'`, `AND`, `OR`,
    /// `NOT` and parentheses, and aggregates are `COUNT`, `SUM`, `AVG`, `MIN` and `MAX`.
    pub fn sql(text: &str) -> Result<Self, crate::VathiDbError> {
        sql::parse(text)
    }

    /// With no joins, a path may start with the collection's name, its short name, or neither,
    /// as in SQL: `u.age`, `users.age` and `age` mean the same field. Rows keep their shape:
    /// under the short name if there is one.
    pub(crate) fn unqualified(mut self) -> Self {
        if !self.joins.is_empty() {
            return self;
        }
        let (name, collection) = (format!("{}.", self.name), format!("{}.", self.collection));
        let short = self.name != self.collection;
        let strip = move |p: String| {
            let rest = p
                .strip_prefix(&name)
                .or_else(|| p.strip_prefix(&collection));
            let rest = rest.unwrap_or(&p);
            match short {
                true => format!("{name}{rest}"),
                false => rest.to_owned(),
            }
        };
        self.filters = std::mem::take(&mut self.filters)
            .into_iter()
            .map(|f| f.map_paths(&strip))
            .collect();
        // A sort by an aggregate's output name sorts the groups, so it keeps its name.
        let outputs: Vec<String> = self.aggregates.iter().map(|a| a.name.clone()).collect();
        self.sort = std::mem::take(&mut self.sort)
            .into_iter()
            .map(|(p, o)| match outputs.contains(&p) {
                true => (p, o),
                false => (strip(p), o),
            })
            .collect();
        self.fields = self
            .fields
            .take()
            .map(|v| v.into_iter().map(&strip).collect());
        self.group_by = std::mem::take(&mut self.group_by)
            .into_iter()
            .map(&strip)
            .collect();
        for a in &mut self.aggregates {
            a.path = a.path.take().map(&strip);
        }
        self
    }

    /// Join another collection in. Rows then hold each document under its collection's
    /// name (or the name given with `named`), with its key at `_key`, so filters, sorting
    /// and fields use paths such as `people.name`.
    pub fn join(mut self, j: Join) -> Self {
        self.joins.push(j);
        self
    }

    /// Where this collection's documents go in joined rows; the collection name by default.
    pub fn named(mut self, name: &str) -> Self {
        self.name = name.to_owned();
        self
    }

    /// The joins, in order.
    pub fn joins(&self) -> &[Join] {
        &self.joins
    }

    /// This collection's name in joined rows.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Keep only documents meeting `f`; several filters must all hold.
    pub fn filter(mut self, f: Filter) -> Self {
        self.filters.push(f);
        self
    }

    /// Sort by a field; later calls break ties. Without one, rows come in key order.
    pub fn sort(mut self, path: &str, order: Order) -> Self {
        self.sort.push((path.to_owned(), order));
        self
    }

    /// Return only these fields (dot paths keep their nesting).
    pub fn select(mut self, paths: &[&str]) -> Self {
        self.fields = Some(paths.iter().map(|p| (*p).to_owned()).collect());
        self
    }

    /// Group matching rows on these fields; each group becomes one row of these fields and
    /// the aggregates. Sorting and paging then apply to the groups.
    pub fn group_by(mut self, paths: &[&str]) -> Self {
        self.group_by = paths.iter().map(|p| (*p).to_owned()).collect();
        self
    }

    /// Add an aggregate column. Without `group_by`, all matching rows form one group.
    pub fn aggregate(mut self, a: Aggregate) -> Self {
        self.aggregates.push(a);
        self
    }

    /// Leave out the first `n` rows.
    pub fn skip(mut self, n: usize) -> Self {
        self.skip = n;
        self
    }

    /// Return at most `n` rows.
    pub fn limit(mut self, n: usize) -> Self {
        self.limit = Some(n);
        self
    }

    /// The collection this query reads.
    pub fn collection(&self) -> &str {
        &self.collection
    }

    /// The filters, all of which must hold.
    pub fn filters(&self) -> &[Filter] {
        &self.filters
    }

    /// Whether a document passes every filter.
    pub fn matches(&self, doc: &Value) -> bool {
        self.filters.iter().all(|f| f.matches(doc))
    }

    /// Group, sort, page and project matching rows, which arrive in key order.
    pub fn finish(&self, mut rows: Vec<Row>) -> Vec<Row> {
        let grouped = !self.group_by.is_empty() || !self.aggregates.is_empty();
        if grouped {
            rows = group::group(rows, &self.group_by, &self.aggregates);
        }
        if !self.sort.is_empty() {
            // A stable sort keeps key order between equal rows.
            rows.sort_by(|a, b| {
                self.sort
                    .iter()
                    .fold(std::cmp::Ordering::Equal, |acc, (p, o)| {
                        acc.then_with(|| {
                            let desc = *o == Order::Descending;
                            filter::sort_order(field(&a.doc, p), field(&b.doc, p), desc)
                        })
                    })
            });
        }
        let take = self.limit.unwrap_or(usize::MAX);
        rows.into_iter()
            .skip(self.skip)
            .take(take)
            .map(|r| Row {
                doc: if grouped { r.doc } else { self.project(r.doc) },
                key: r.key,
            })
            .collect()
    }

    fn project(&self, doc: Value) -> Value {
        let Some(paths) = &self.fields else {
            return doc;
        };
        let mut out = Value::Object(Map::new());
        for p in paths {
            if let Some(v) = field(&doc, p) {
                insert(&mut out, p, v.clone());
            }
        }
        out
    }
}

/// Put `value` at a dot path, creating objects on the way.
fn insert(target: &mut Value, path: &str, value: Value) {
    let mut parts = path.split('.').peekable();
    let mut at = target;
    while let Some(part) = parts.next() {
        let Value::Object(m) = at else { return };
        if parts.peek().is_none() {
            m.insert(part.to_owned(), value);
            return;
        }
        at = m
            .entry(part.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}
