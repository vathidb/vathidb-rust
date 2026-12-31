//! What this store last saw of its file, to notice when another program changed it.

use std::path::Path;

use super::storage::Storage;
use crate::VathiDbError;

/// Shorter than any commit entry, so these bytes always hold part of the last commit, whose tag
/// covers the whole state: a change that keeps the length still changes them.
const TAIL: usize = 64;

/// The file's length and last bytes. Empty for a file that does not exist yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnDisk {
    len: u64,
    tail: [u8; TAIL],
}

impl OnDisk {
    pub const NONE: OnDisk = OnDisk {
        len: 0,
        tail: [0; TAIL],
    };

    /// A file of `len` bytes that ends with `end`.
    pub fn new(len: u64, end: &[u8]) -> Self {
        let last = &end[end.len().saturating_sub(TAIL)..];
        let mut tail = [0; TAIL];
        tail[..last.len()].copy_from_slice(last);
        OnDisk { len, tail }
    }

    /// The file as it is now.
    pub fn read(disk: &dyn Storage, path: &Path) -> Result<Self, VathiDbError> {
        let len = disk.size(path)?.unwrap_or(0);
        let n = len.min(TAIL as u64);
        match n {
            0 => Ok(Self::NONE),
            _ => Ok(Self::new(len, &disk.read_at(path, len - n, n as usize)?)),
        }
    }

    /// Where the file ends.
    pub fn len(&self) -> u64 {
        self.len
    }
}

impl super::Store {
    /// True if another program changed the file since this store last read or wrote it.
    pub(super) fn behind(&self) -> Result<bool, VathiDbError> {
        Ok(OnDisk::read(&*self.storage, &self.path)? != self.disk)
    }

    /// True if another program wrote since this store did; a torn tail it cut off is its own.
    pub(super) fn others_wrote(&self) -> Result<bool, VathiDbError> {
        let now = OnDisk::read(&*self.storage, &self.path)?;
        Ok(now != self.disk && Some(now) != self.cut)
    }

    /// Refuse work signed with this database's keys before the database is on disk: its salt
    /// and keys exist only in memory until the first write, and a new open makes new ones.
    pub(super) fn must_be_saved(&self) -> Result<(), VathiDbError> {
        // A power loss may still take records whose sync failed, so sign and publish none yet.
        if self.sync_failed {
            return Err(VathiDbError::Io(std::io::Error::other(
                "the last write's sync failed and its rewrite did not finish; write again first",
            )));
        }
        match self.storage.size(&self.path)? {
            Some(_) => Ok(()),
            None => Err(VathiDbError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the database is not saved yet; write a record first",
            ))),
        }
    }
}
