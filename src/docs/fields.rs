//! Field indexes: from a JSON field's value to the documents holding it, in value order.

use std::collections::HashMap;
use std::ops::Bound;

use serde_json::Value;

use crate::btree::BTree;
use crate::index::{Direction, KeyValue, encode_key, prefix_end, with_record_id};
use crate::query::Filter;

/// B+ tree order for field indexes.
const ORDER: usize = 64;

/// Live documents of one collection by the value at one field path.
#[derive(Clone)]
pub struct FieldIndex {
    /// Encoded value, then the record id of the document's latest version.
    tree: BTree,
    /// Each indexed document's tree key, to remove it when it changes.
    by_key: HashMap<String, Vec<u8>>,
}

impl Default for FieldIndex {
    fn default() -> Self {
        FieldIndex {
            tree: BTree::new(ORDER),
            by_key: HashMap::new(),
        }
    }
}

impl FieldIndex {
    /// Point `key` at its new version `id` with field value `value`, or drop it on `None`.
    pub fn set(&mut self, key: &str, id: u64, value: Option<&Value>) {
        if let Some(old) = self.by_key.remove(key) {
            self.tree.remove(&old);
        }
        if let Some(enc) = value.and_then(encode) {
            let k = with_record_id(enc, id);
            self.tree.insert(&k, id);
            self.by_key.insert(key.to_owned(), k);
        }
    }

    /// A proof of every entry `filter`'s range holds, and the root it checks against.
    pub fn prove(&self, filter: &Filter) -> Option<(crate::btree::Proof, [u8; 32])> {
        let (start, end) = bounds(filter)?;
        Some(self.tree.prove_with_root(as_ref(&start), as_ref(&end)))
    }

    /// Record ids that may meet `filter`, or `None` if this index can't narrow it.
    pub fn candidates(&self, filter: &Filter) -> Option<Vec<u64>> {
        let (start, end) = bounds(filter)?;
        let range = self.tree.range(as_ref(&start), as_ref(&end));
        Some(range.map(|(_, id)| id).collect())
    }
}

/// The encoded value; numbers as floats, so the order matches the filters' comparison.
fn encode(v: &Value) -> Option<Vec<u8>> {
    let kv = match v {
        // Adding 0.0 turns -0.0 into 0.0, which filters treat as equal.
        Value::Number(n) => KeyValue::Float(n.as_f64()? + 0.0),
        Value::String(s) => KeyValue::Text(s.clone()),
        Value::Bool(b) => KeyValue::Bool(*b),
        _ => return None,
    };
    encode_key(&[(kv, Direction::Ascending)]).ok()
}

/// The encoded key range a filter covers.
pub type Range = (Bound<Vec<u8>>, Bound<Vec<u8>>);

/// Key range holding every value that can meet `filter`.
pub fn bounds(filter: &Filter) -> Option<Range> {
    use Bound::{Excluded, Included, Unbounded};
    if let Filter::StartsWith(_, p) = filter {
        let mut enc = encode(&Value::String(p.clone()))?;
        enc.truncate(enc.len() - 2); // Without the end marker, it is a prefix of longer text.
        let end = prefix_end(&enc).map_or(Unbounded, Excluded);
        return Some((Included(enc), end));
    }
    let v = match filter {
        Filter::Eq(_, v) | Filter::Lt(_, v) | Filter::Lte(_, v) => v,
        Filter::Gt(_, v) | Filter::Gte(_, v) => v,
        _ => return None,
    };
    let enc = encode(v)?;
    let after = |k: &[u8]| prefix_end(k).map_or(Unbounded, Excluded);
    // Ranges stay within one kind of value; booleans only match by equality.
    if v.is_boolean() && !matches!(filter, Filter::Eq(..)) {
        return None;
    }
    let kind = vec![enc[0]];
    Some(match filter {
        Filter::Eq(..) => (Included(enc.clone()), after(&enc)),
        // Large floats round, so include `v`'s own; the exact filter drops the equal ones.
        Filter::Lt(..) if rounds(v) => (Included(kind), after(&enc)),
        Filter::Gt(..) if rounds(v) => (Included(enc), after(&kind)),
        Filter::Lt(..) => (Included(kind), Excluded(enc)),
        Filter::Lte(..) => (Included(kind), after(&enc)),
        Filter::Gt(..) => (Included(prefix_end(&enc)?), after(&kind)),
        _ => (Included(enc), after(&kind)),
    })
}

/// Whether `v` is a number large enough (2^53) that different integers share its float.
fn rounds(v: &Value) -> bool {
    v.as_f64()
        .is_some_and(|f| f.abs() >= 9_007_199_254_740_992.0)
}

/// A borrowed view of an owned bound.
pub fn as_ref(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    b.as_ref().map(Vec::as_slice)
}

/// The field path a filter tests, if it is one an index can serve.
pub fn path_of(filter: &Filter) -> Option<&str> {
    match filter {
        Filter::Eq(p, _) | Filter::Lt(p, _) | Filter::Lte(p, _) => Some(p),
        Filter::Gt(p, _) | Filter::Gte(p, _) | Filter::StartsWith(p, _) => Some(p),
        _ => None,
    }
}

/// A collection's field and text index paths, to build again after a failed batch.
pub type Indexed = (Vec<String>, Vec<String>);
