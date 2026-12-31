//! Reading records back from the log file, for records memory keeps only the place and hash of.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::entry::Entry;
use super::storage::Storage;
use super::{file, log};
use crate::VathiDbError;
use crate::chain::Record;
use crate::encoding::decode_hex_vec;

/// The database file, shared with readers on other threads.
#[derive(Clone)]
pub struct LogFile {
    storage: Arc<dyn Storage>,
    path: Arc<PathBuf>,
    /// Where each record is after the file was rewritten: found with one scan, then shared.
    moved: Arc<Mutex<HashMap<u64, (u64, u32)>>>,
}

impl LogFile {
    pub fn new(storage: Arc<dyn Storage>, path: &Path) -> Self {
        LogFile {
            storage,
            path: Arc::new(path.to_path_buf()),
            moved: Arc::default(),
        }
    }

    /// The ciphertext of `r`, from memory or read back from the file.
    pub fn ciphertext(&self, r: &Record) -> Result<Vec<u8>, VathiDbError> {
        let hex = match r.ciphertext.is_empty() && r.kept_at.is_some() {
            true => self.record(r)?.ciphertext,
            false => r.ciphertext.clone(),
        };
        decode_hex_vec(&hex).ok_or(VathiDbError::Decrypt)
    }

    /// `r` as the file holds it, which must match the hash memory kept.
    pub fn record(&self, r: &Record) -> Result<Record, VathiDbError> {
        if let Some(f) = r.kept_at.and_then(|at| self.read_at(r, at)) {
            return Ok(f);
        }
        // A rewritten file holds the records elsewhere: scan it again only if known places are stale.
        let known = self
            .moved
            .lock()
            .map_err(|_| VathiDbError::Conflict)?
            .get(&r.id)
            .copied();
        if let Some(f) = known.and_then(|at| self.read_at(r, at)) {
            return Ok(f);
        }
        let bytes = self.storage.read(&self.path)?;
        if !log::has_magic(&bytes) {
            return file::parse(&bytes)?
                .records
                .into_iter()
                .find(|f| f.id == r.id && f.hash() == r.hash())
                .ok_or(VathiDbError::BrokenChain(r.id));
        }
        let mut places = HashMap::new();
        for f in log::parse(&bytes)?.iter().skip(1) {
            if let Ok(Entry::Record(found)) = Entry::decode(f.payload) {
                let len = f.payload.len();
                places.insert(found.id, (f.end - len as u64, len as u32));
            }
        }
        let at = places.get(&r.id).copied();
        *self.moved.lock().map_err(|_| VathiDbError::Conflict)? = places;
        at.and_then(|at| self.read_at(r, at))
            .ok_or(VathiDbError::BrokenChain(r.id))
    }

    /// The record at `(start, len)`, if it is `r`.
    fn read_at(&self, r: &Record, (start, len): (u64, u32)) -> Option<Record> {
        let bytes = self.storage.read_at(&self.path, start, len as usize).ok()?;
        match Entry::decode(&bytes) {
            Ok(Entry::Record(f)) if f.hash() == r.hash() => Some(f),
            _ => None,
        }
    }
}
