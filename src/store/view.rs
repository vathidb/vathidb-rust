//! Reading records without the store: shared views, and readers that run on other threads.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::Store;
use super::epochs::Epoch;
use super::log_file::LogFile;
use super::memlock::Held;
use super::snapshot::Snapshot;
use crate::VathiDbError;
use crate::chain::Record;
use crate::crypto::{self, Keys, SALT_LEN, compress, padding};
use crate::docs::DocIndex;
use crate::docs::op::DocOp;

/// What reading needs, borrowed from a store or a reader.
#[derive(Clone, Copy)]
pub(super) struct View<'a> {
    pub salt: &'a [u8; SALT_LEN],
    pub records: &'a [Arc<Record>],
    pub keys: &'a Keys,
    pub epochs: &'a [Epoch],
    pub docs: &'a DocIndex,
    pub file: &'a LogFile,
}

impl View<'_> {
    /// The keys that encrypted record `id`.
    pub(super) fn keys_of(&self, id: u64) -> &Keys {
        self.epochs
            .iter()
            .find(|e| id < e.since)
            .map_or(self.keys, |e| &e.keys)
    }

    /// Decrypt the record with this id; the plaintext is wiped from memory when dropped.
    pub fn get(&self, id: u64) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        let r = usize::try_from(id)
            .ok()
            .and_then(|i| self.records.get(i))
            .ok_or(VathiDbError::NotFound(id))?;
        let ct = self.file.ciphertext(r)?;
        let keys = self.keys_of(id);
        if r.db.is_none() {
            // Written before format version 5: one key for all records, no associated data.
            return crypto::decrypt(&keys.enc, &ct, &[]);
        }
        let aad = Record::aad(r.name(), self.salt, id);
        let key = keys.record_key(&aad)?;
        let cipher = r.cipher.as_deref();
        let packed = cipher.and_then(|c| c.strip_prefix(compress::PREFIX));
        let plain = padding::unpad(crypto::decrypt_as(packed.or(cipher), &key, &ct, &aad)?)?;
        match packed {
            Some(_) => compress::decompress(&plain),
            None => Ok(plain),
        }
    }

    /// The body of the document version stored in record `id`.
    pub fn doc_body(&self, id: u64) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        let plain = self.get(id)?;
        let op = DocOp::decode(&plain).ok_or(VathiDbError::Decrypt)?;
        Ok(Zeroizing::new(op.body.to_vec()))
    }
}

/// A frozen copy of the database that can move to another thread. It shares records, keys and
/// indexes with the store, so making one is cheap, and the store keeps writing meanwhile.
#[derive(Clone)]
pub struct Reader {
    salt: [u8; SALT_LEN],
    records: Vec<Arc<Record>>,
    keys: Arc<Held>,
    epochs: Vec<Epoch>,
    docs: Arc<DocIndex>,
    file: LogFile,
}

impl Reader {
    /// A view of everything this reader holds.
    pub fn snapshot(&self) -> Snapshot<'_> {
        Snapshot::new(self.view(), self.records.len() as u64)
    }

    fn view(&self) -> View<'_> {
        View {
            salt: &self.salt,
            records: &self.records,
            keys: &self.keys,
            epochs: &self.epochs,
            docs: &self.docs,
            file: &self.file,
        }
    }
}

impl Store {
    /// A reader of the database as it is now, for another thread; later writes don't reach it.
    pub fn reader(&self) -> Reader {
        Reader {
            salt: self.salt,
            records: self.records.clone(),
            keys: self.keys.clone(),
            epochs: self.epochs.clone(),
            docs: self.docs.clone(),
            file: self.file.clone(),
        }
    }

    pub(super) fn view(&self) -> View<'_> {
        View {
            salt: &self.salt,
            records: &self.records,
            keys: &self.keys,
            epochs: &self.epochs,
            docs: &self.docs,
            file: &self.file,
        }
    }

    /// The documents index for changing; copied first if a reader still shares it.
    pub(super) fn docs_mut(&mut self) -> &mut DocIndex {
        Arc::make_mut(&mut self.docs)
    }

    /// Decrypt the record with this id; the plaintext is wiped from memory when dropped.
    pub fn get(&self, id: u64) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        self.view().get(id)
    }

    /// The body of the document version stored in record `id`.
    pub(super) fn doc_body(&self, id: u64) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        self.view().doc_body(id)
    }
}
