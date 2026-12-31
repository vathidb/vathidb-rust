//! Documents in named collections, stored as records so every version stays in the signed chain.

use zeroize::Zeroizing;

use super::Store;
use crate::VathiDbError;
use crate::docs::op::{Action, DocOp, validate_name};
use crate::signing::Identity;

impl Store {
    /// Add a new document; fails if `key` already exists in `collection`.
    pub fn insert(
        &mut self,
        author: &Identity,
        collection: &str,
        key: &str,
        body: &[u8],
    ) -> Result<u64, VathiDbError> {
        if self.docs.latest(collection, key).is_some() {
            return Err(exists(collection, key));
        }
        self.write_doc(author, Action::Put, collection, key, body)
    }

    /// Replace an existing document; fails if it does not exist.
    pub fn update(
        &mut self,
        author: &Identity,
        collection: &str,
        key: &str,
        body: &[u8],
    ) -> Result<u64, VathiDbError> {
        self.require(collection, key)?;
        self.write_doc(author, Action::Put, collection, key, body)
    }

    /// Remove a document from its collection; its earlier versions stay in the chain.
    pub fn delete(
        &mut self,
        author: &Identity,
        collection: &str,
        key: &str,
    ) -> Result<u64, VathiDbError> {
        self.require(collection, key)?;
        self.write_doc(author, Action::Delete, collection, key, &[])
    }

    /// The latest body of a live document, wiped from memory when dropped.
    pub fn get_doc(&self, collection: &str, key: &str) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        self.doc_body(self.require(collection, key)?)
    }

    /// Live document keys in `collection`, sorted.
    pub fn keys(&self, collection: &str) -> Vec<String> {
        self.docs.keys(collection)
    }

    /// Collections with at least one live document, sorted.
    pub fn collections(&self) -> Vec<String> {
        self.docs.collections()
    }

    /// Record IDs of every change to this document (puts and deletes), oldest first.
    pub fn history(&self, collection: &str, key: &str) -> Vec<u64> {
        self.docs.history(collection, key)
    }

    fn require(&self, collection: &str, key: &str) -> Result<u64, VathiDbError> {
        self.docs
            .latest(collection, key)
            .ok_or_else(|| VathiDbError::DocumentNotFound {
                collection: collection.into(),
                key: key.into(),
            })
    }

    fn write_doc(
        &mut self,
        author: &Identity,
        action: Action,
        collection: &str,
        key: &str,
        body: &[u8],
    ) -> Result<u64, VathiDbError> {
        validate_name(collection)?;
        validate_name(key)?;
        let op = DocOp {
            action,
            collection,
            key,
            body,
        };
        let plain = Zeroizing::new(op.encode(self.keys.labels));
        let before = self.records.len();
        let written = self.append(author, &plain);
        // A record on disk stays even if the anchor update after it failed; index it too.
        if self.records.len() > before {
            self.docs_mut().apply(before as u64, &op)?;
        }
        let id = written?;
        self.checkpoint_if_due();
        Ok(id)
    }

    /// Add records from index `from` on to the collections index; plain records are skipped.
    pub(super) fn rebuild_documents(&mut self, from: usize) -> Result<(), VathiDbError> {
        for id in from as u64..self.records.len() as u64 {
            let plain = self.get(id)?;
            if let Some(op) = DocOp::decode(&plain) {
                self.docs_mut().apply(id, &op)?;
            }
        }
        Ok(())
    }
}

impl Store {
    /// End a batch's document changes; a failed batch builds the collections it touched again.
    pub(super) fn end_doc_batch(&mut self, keep: bool) -> Result<(), VathiDbError> {
        for (name, before) in self.docs_mut().end_batch(keep) {
            let Some((fields, texts)) = before else {
                continue;
            };
            for id in 0..self.records.len() as u64 {
                let plain = self.get(id)?;
                match DocOp::decode(&plain) {
                    Some(op) if op.collection == name => self.docs_mut().apply(id, &op)?,
                    _ => {}
                }
            }
            fields
                .iter()
                .try_for_each(|p| self.create_index(&name, p))?;
            texts
                .iter()
                .try_for_each(|p| self.create_text_index(&name, p))?;
        }
        Ok(())
    }
}

fn exists(collection: &str, key: &str) -> VathiDbError {
    VathiDbError::DocumentExists {
        collection: collection.into(),
        key: key.into(),
    }
}
