//! Collections of documents: an in-memory index from each document key to its latest record.

pub mod fields;
// Building blocks for tests and tools, not a stable part of the API.
#[doc(hidden)]
pub mod op;
mod text;

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::VathiDbError;
use crate::btree::BTree;
use crate::index::{Direction, KeyValue, encode_key};
use crate::query::{Filter, field};
use fields::FieldIndex;
use op::{Action, DocOp};
use text::TextIndex;

/// B+ tree order for collection indexes.
const ORDER: usize = 64;

/// Every collection's index, rebuilt from the records on open.
#[derive(Default, Clone)]
pub struct DocIndex {
    collections: HashMap<String, Collection>,
    /// While a batch runs: each collection it changed, with its field and text index paths.
    undo: Option<HashMap<String, Option<fields::Indexed>>>,
}

/// One collection: live keys in a B+ tree, plus every version of every key.
#[derive(Clone)]
struct Collection {
    live: BTree,
    names: HashMap<u64, String>,
    history: HashMap<String, Vec<u64>>,
    /// Records that deleted a document.
    deletes: HashSet<u64>,
    /// Field indexes by field path.
    fields: HashMap<String, FieldIndex>,
    /// Full-text indexes by field path.
    texts: HashMap<String, TextIndex>,
}

impl Default for Collection {
    fn default() -> Self {
        Collection {
            live: BTree::new(ORDER),
            names: HashMap::new(),
            history: HashMap::new(),
            deletes: HashSet::new(),
            fields: HashMap::new(),
            texts: HashMap::new(),
        }
    }
}

impl DocIndex {
    /// Start noting the collections that change, so `end_batch(false)` can rebuild them.
    pub fn start_batch(&mut self) {
        self.undo = Some(HashMap::new());
    }

    /// Stop remembering; unless `keep`, drop the changed collections and return them to rebuild.
    pub fn end_batch(&mut self, keep: bool) -> Vec<(String, Option<fields::Indexed>)> {
        let changed = self.undo.take().filter(|_| !keep).unwrap_or_default();
        let back: Vec<_> = changed.into_iter().collect();
        back.iter()
            .for_each(|(name, _)| _ = self.collections.remove(name));
        back
    }

    /// `collection`, ready to change; a batch notes its index paths, never a copy of it.
    fn changing(&mut self, collection: &str) -> &mut Collection {
        if let Some(undo) = &mut self.undo
            && !undo.contains_key(collection)
        {
            let paths = (self.collections.get(collection)).map(|c| {
                (
                    c.fields.keys().cloned().collect(),
                    c.texts.keys().cloned().collect(),
                )
            });
            undo.insert(collection.to_owned(), paths);
        }
        self.collections.entry(collection.to_owned()).or_default()
    }

    /// Record that record `id` carries operation `op`.
    pub fn apply(&mut self, id: u64, op: &DocOp<'_>) -> Result<(), VathiDbError> {
        let c = self.changing(op.collection);
        let key = index_key(op.key)?;
        let previous = match op.action {
            Action::Put => c.live.insert(&key, id),
            Action::Delete => c.live.remove(&key),
        };
        if let Some(old) = previous {
            c.names.remove(&old);
        }
        match op.action {
            Action::Put => _ = c.names.insert(id, op.key.to_owned()),
            Action::Delete => _ = c.deletes.insert(id),
        }
        c.history.entry(op.key.to_owned()).or_default().push(id);
        if !c.fields.is_empty() || !c.texts.is_empty() {
            let doc = (op.action == Action::Put)
                .then(|| serde_json::from_slice::<Value>(op.body).ok())
                .flatten();
            let at = |path: &str| doc.as_ref().and_then(|d| field(d, path));
            for (path, index) in &mut c.fields {
                index.set(op.key, id, at(path));
            }
            for (path, index) in &mut c.texts {
                index.set(op.key, at(path).and_then(Value::as_str));
            }
        }
        Ok(())
    }

    /// Whether `collection` has an index on `path`.
    pub fn has_field_index(&self, collection: &str, path: &str) -> bool {
        self.collections
            .get(collection)
            .is_some_and(|c| c.fields.contains_key(path))
    }

    /// Add an index on `path`, given every live document's record id and parsed body.
    pub fn add_field_index(&mut self, collection: &str, path: &str, docs: &[(u64, Value)]) {
        let c = self.changing(collection);
        let mut index = FieldIndex::default();
        for (id, doc) in docs {
            if let Some(key) = c.names.get(id) {
                index.set(key, *id, field(doc, path));
            }
        }
        c.fields.insert(path.to_owned(), index);
    }

    /// A proof of every index entry `filter` covers on `collection`'s index of `path`.
    pub fn prove_field(
        &self,
        collection: &str,
        path: &str,
        filter: &Filter,
    ) -> Option<(crate::btree::Proof, [u8; 32])> {
        self.collections
            .get(collection)?
            .fields
            .get(path)?
            .prove(filter)
    }

    /// Whether `collection` has a full-text index on `path`.
    pub fn has_text_index(&self, collection: &str, path: &str) -> bool {
        self.collections
            .get(collection)
            .is_some_and(|c| c.texts.contains_key(path))
    }

    /// Add a full-text index on `path`, given every live document's record id and parsed body.
    pub fn add_text_index(&mut self, collection: &str, path: &str, docs: &[(u64, Value)]) {
        let c = self.changing(collection);
        let mut index = TextIndex::default();
        for (id, doc) in docs {
            if let Some(key) = c.names.get(id) {
                index.set(key, field(doc, path).and_then(Value::as_str));
            }
        }
        c.texts.insert(path.to_owned(), index);
    }

    /// Keys whose text at `path` holds any word of `query`, best first, with scores; `None`
    /// if there is no full-text index on it.
    pub fn search(&self, collection: &str, path: &str, query: &str) -> Option<Vec<(String, f64)>> {
        Some(
            self.collections
                .get(collection)?
                .texts
                .get(path)?
                .search(query),
        )
    }

    /// Live keys that may meet every filter, in key order, found through a field index;
    /// `None` if no filter can use one.
    pub fn candidates(&self, collection: &str, filters: &[Filter]) -> Option<Vec<String>> {
        let c = self.collections.get(collection)?;
        let ids = filters.iter().find_map(|f| {
            let index = c.fields.get(fields::path_of(f)?)?;
            index.candidates(f)
        })?;
        let mut keys: Vec<(Vec<u8>, String)> = ids
            .iter()
            .filter_map(|id| c.names.get(id))
            .filter_map(|k| Some((index_key(k).ok()?, k.clone())))
            .collect();
        keys.sort_unstable();
        Some(keys.into_iter().map(|(_, k)| k).collect())
    }

    /// The record holding the latest version of a live document.
    pub fn latest(&self, collection: &str, key: &str) -> Option<u64> {
        let c = self.collections.get(collection)?;
        c.live.get(&index_key(key).ok()?)
    }

    /// Live keys of a collection, in sorted order.
    pub fn keys(&self, collection: &str) -> Vec<String> {
        let Some(c) = self.collections.get(collection) else {
            return Vec::new();
        };
        c.live
            .iter()
            .filter_map(|(_, id)| c.names.get(&id).cloned())
            .collect()
    }

    /// Every record that changed this document (puts and deletes), oldest first.
    pub fn history(&self, collection: &str, key: &str) -> Vec<u64> {
        self.collections
            .get(collection)
            .and_then(|c| c.history.get(key).cloned())
            .unwrap_or_default()
    }

    /// Every operation applied, in record order: id, put (or delete), collection, key.
    pub fn ops(&self) -> Vec<(u64, bool, String, String)> {
        let mut ops: Vec<_> = self
            .collections
            .iter()
            .flat_map(|(name, c)| {
                c.history.iter().flat_map(move |(key, ids)| {
                    ids.iter()
                        .map(move |id| (*id, !c.deletes.contains(id), name.clone(), key.clone()))
                })
            })
            .collect();
        ops.sort_unstable_by_key(|op| op.0);
        ops
    }

    /// The record holding a document's version as it stood before record `len`, if live then.
    pub fn latest_before(&self, collection: &str, key: &str, len: u64) -> Option<u64> {
        let c = self.collections.get(collection)?;
        c.latest_before(key, len)
    }

    /// Keys of a collection that were live before record `len`, in index order.
    pub fn keys_before(&self, collection: &str, len: u64) -> Vec<String> {
        let Some(c) = self.collections.get(collection) else {
            return Vec::new();
        };
        let mut keys: Vec<(Vec<u8>, String)> = c
            .history
            .keys()
            .filter(|k| c.latest_before(k, len).is_some())
            .filter_map(|k| Some((index_key(k).ok()?, k.clone())))
            .collect();
        keys.sort_unstable();
        keys.into_iter().map(|(_, k)| k).collect()
    }

    /// Collections with a live document before record `len`, sorted.
    pub fn collections_before(&self, len: u64) -> Vec<String> {
        let mut names: Vec<String> = self
            .collections
            .iter()
            .filter(|(_, c)| c.history.keys().any(|k| c.latest_before(k, len).is_some()))
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }

    /// Names of collections that have at least one live document, sorted.
    pub fn collections(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .collections
            .iter()
            .filter(|(_, c)| !c.live.is_empty())
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }
}

impl Collection {
    /// The last change to `key` before record `len`, unless that change deleted it.
    fn latest_before(&self, key: &str, len: u64) -> Option<u64> {
        let ids = self.history.get(key)?;
        let id = *ids.iter().take_while(|&&id| id < len).last()?;
        (!self.deletes.contains(&id)).then_some(id)
    }
}

fn index_key(key: &str) -> Result<Vec<u8>, VathiDbError> {
    encode_key(&[(KeyValue::Text(key.to_owned()), Direction::Ascending)])
}
