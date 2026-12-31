//! Point-in-time reads: the database exactly as it stood after an earlier record.

use zeroize::Zeroizing;

use super::Store;
use super::view::View;
use crate::VathiDbError;

/// A read-only view of the first `len` records; later writes are not visible through it.
pub struct Snapshot<'a> {
    pub(super) view: View<'a>,
    pub(super) len: u64,
}

impl Store {
    /// A view of the database as it is now.
    pub fn snapshot(&self) -> Snapshot<'_> {
        Snapshot::new(self.view(), self.records.len() as u64)
    }

    /// A view of the database as it stood when it held `len` records.
    pub fn as_of(&self, len: u64) -> Result<Snapshot<'_>, VathiDbError> {
        if len > self.records.len() as u64 {
            return Err(more_than_held(len, self.records.len()));
        }
        Ok(Snapshot::new(self.view(), len))
    }
}

impl<'a> Snapshot<'a> {
    pub(super) fn new(view: View<'a>, len: u64) -> Self {
        Snapshot { view, len }
    }
}

impl Snapshot<'_> {
    /// Number of records in this view.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// True if the view holds no records.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Decrypt a record in this view.
    pub fn get(&self, id: u64) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        if id >= self.len {
            return Err(VathiDbError::NotFound(id));
        }
        self.view.get(id)
    }

    /// A document's body as it stood in this view.
    pub fn get_doc(&self, collection: &str, key: &str) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        let id = self
            .view
            .docs
            .latest_before(collection, key, self.len)
            .ok_or_else(|| VathiDbError::DocumentNotFound {
                collection: collection.into(),
                key: key.into(),
            })?;
        self.view.doc_body(id)
    }

    /// Document keys live in `collection` in this view, sorted.
    pub fn keys(&self, collection: &str) -> Vec<String> {
        // A view of now reads the live tree, not every key the collection ever held.
        match self.len == self.view.records.len() as u64 {
            true => self.view.docs.keys(collection),
            false => self.view.docs.keys_before(collection, self.len),
        }
    }

    /// Collections with a live document in this view, sorted.
    pub fn collections(&self) -> Vec<String> {
        self.view.docs.collections_before(self.len)
    }

    /// Record IDs of every change to this document in this view, oldest first.
    pub fn history(&self, collection: &str, key: &str) -> Vec<u64> {
        let mut ids = self.view.docs.history(collection, key);
        ids.retain(|&id| id < self.len);
        ids
    }
}

/// The error for asking about more records than the database holds.
pub(super) fn more_than_held(asked: u64, held: usize) -> VathiDbError {
    VathiDbError::InvalidQuery(format!(
        "the database holds {held} records, fewer than the {asked} asked for"
    ))
}
