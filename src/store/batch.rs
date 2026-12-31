//! Batches: many records under one commit, one disk sync and one anchor update, and one seal
//! per author in place of each record's post-quantum signatures.

use super::entry::Entry;
use super::seal::{self, Seal};
use super::{Store, signers};
use crate::VathiDbError;
use crate::signing::Identity;

/// Writes collected by `Store::batch`; nothing reaches the disk until the batch ends.
pub struct Batch<'a, 'id> {
    store: &'a mut Store,
    /// Everyone who wrote in the batch, to seal their records at the end.
    authors: Vec<&'id Identity>,
}

impl Store {
    /// Run `build` and save every record it writes with one commit, so a crash keeps all of
    /// them or none. If `build` or the write fails, none of the batch is kept.
    pub fn batch<'id, T>(
        &mut self,
        build: impl FnOnce(&mut Batch<'_, 'id>) -> Result<T, VathiDbError>,
    ) -> Result<T, VathiDbError> {
        // A pending key epoch starts here, and is put back if the batch writes nothing.
        let epoch = [
            self.epochs.len(),
            self.trusted.len(),
            self.pq.len(),
            self.slh.len(),
        ];
        self.start_epoch_before_write()?;
        let (records, pq, seals, disk) = (
            self.records.len(),
            self.pq.len(),
            self.seals.len(),
            self.disk,
        );
        // Only the collections the batch changes are copied, to put back if it fails.
        self.docs_mut().start_batch();
        self.pending = Some(Vec::new());
        let mut batch = Batch {
            store: self,
            authors: Vec::new(),
        };
        // A panic in `build` ends the batch like an error, so the store never stays in batch mode.
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build(&mut batch)));
        let authors = std::mem::take(&mut batch.authors);
        let pending = self.pending.take().unwrap_or_default();
        let built = match built {
            Ok(built) => built,
            Err(panic) => {
                self.records.truncate(records);
                self.pq.truncate(pq);
                self.seals.truncate(seals);
                self.undo_epoch(epoch);
                // The panic goes on regardless; a failed rebuild can't be reported over it.
                drop(self.end_doc_batch(false));
                std::panic::resume_unwind(panic);
            }
        };
        let wrote = !pending.is_empty();
        let result = built.and_then(|value| {
            if wrote {
                let sealed = self.seal(records, &authors)?;
                self.write_change(pending.into_iter().chain(sealed).collect())?;
            }
            Ok(value)
        });
        match result {
            Ok(value) => {
                if !wrote {
                    self.undo_epoch(epoch);
                }
                self.end_doc_batch(true)?;
                self.checkpoint_if_due();
                Ok(value)
            }
            Err(e) => {
                // Undo only if nothing reached the disk, so memory always matches the file.
                let undo = self.disk == disk;
                if undo {
                    self.records.truncate(records);
                    self.pq.truncate(pq);
                    self.seals.truncate(seals);
                    self.undo_epoch(epoch);
                }
                self.end_doc_batch(!undo)?;
                Err(e)
            }
        }
    }

    /// Seal each author's records from `from` on, checking the seals before they are written.
    fn seal(&mut self, from: usize, authors: &[&Identity]) -> Result<Vec<Entry>, VathiDbError> {
        let (Some(last), false) = (self.records.last().cloned(), self.strict_signing) else {
            return Ok(Vec::new());
        };
        let (labels, start) = (self.keys.labels, self.seals.len());
        for author in authors {
            let key = author.public_key();
            let Some(first) = self.records[from..]
                .iter()
                .position(|r| r.author == hex::encode(key))
            else {
                continue;
            };
            let slh = signers::has_key(&self.slh, &key);
            let first = (from + first) as u64;
            let seal = Seal::new(author, labels, &self.salt, first, &last, slh);
            self.seals.push(seal);
        }
        // A faulty signature would make the batch unreadable, and can leak the signing key.
        let keys = (self.pq.as_slice(), self.slh.as_slice());
        let new = &self.seals[start..];
        let range = (from, self.records.len());
        seal::check(new, &self.records, range, labels, &self.salt, keys)?;
        Ok(new.iter().cloned().map(Entry::Seal).collect())
    }
}

impl<'id> Batch<'_, 'id> {
    /// Run one write, and seal for its author only if the write was accepted: an identity whose
    /// write was refused, such as an older, weaker key of a signer, must not sign the seal.
    fn noted(
        &mut self,
        author: &'id Identity,
        write: impl FnOnce(&mut Store) -> Result<u64, VathiDbError>,
    ) -> Result<u64, VathiDbError> {
        let id = write(self.store)?;
        let key = author.public_key();
        if !self.authors.iter().any(|a| a.public_key() == key) {
            self.authors.push(author);
        }
        Ok(id)
    }

    /// `Store::put`, as part of the batch.
    pub fn put(&mut self, author: &'id Identity, data: &[u8]) -> Result<u64, VathiDbError> {
        self.noted(author, |s| s.put(author, data))
    }

    /// `Store::insert`, as part of the batch.
    pub fn insert(
        &mut self,
        author: &'id Identity,
        collection: &str,
        key: &str,
        body: &[u8],
    ) -> Result<u64, VathiDbError> {
        self.noted(author, |s| s.insert(author, collection, key, body))
    }

    /// `Store::update`, as part of the batch.
    pub fn update(
        &mut self,
        author: &'id Identity,
        collection: &str,
        key: &str,
        body: &[u8],
    ) -> Result<u64, VathiDbError> {
        self.noted(author, |s| s.update(author, collection, key, body))
    }

    /// `Store::delete`, as part of the batch.
    pub fn delete(
        &mut self,
        author: &'id Identity,
        collection: &str,
        key: &str,
    ) -> Result<u64, VathiDbError> {
        self.noted(author, |s| s.delete(author, collection, key))
    }

    /// Read a document as the batch has left it so far.
    pub fn get_doc(
        &self,
        collection: &str,
        key: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, VathiDbError> {
        self.store.get_doc(collection, key)
    }
}
