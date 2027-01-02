//! Records keep only their place in the file and their hash once checked; the rest is read
//! back from the file when needed.

use std::sync::Arc;

use super::entry::Entry;
use super::{Store, retire, verify};
use crate::VathiDbError;
use crate::chain::Record;

/// Records held in full at once while verifying.
const CHUNK: usize = 4096;
/// Bytes of slimmed records read back at once while verifying, so large records are checked a few at a time.
const CHUNK_BYTES: u64 = 64 << 20;

impl Store {
    /// Slim down the records already checked and in the file.
    pub(super) fn keep_lean(&mut self) {
        let len = self.records.len();
        for r in &mut self.records[self.lean.min(len)..] {
            Arc::make_mut(r).make_lean();
        }
        self.lean = len;
    }

    /// Note where each written record starts in the file, from the entries and their places.
    pub(super) fn place(&mut self, entries: &[Option<u64>], starts: &[u64], lens: &[usize]) {
        for ((id, &start), &len) in entries.iter().zip(starts).zip(lens) {
            let Some(r) = id.and_then(|id| self.records.get_mut(id as usize)) else {
                continue;
            };
            Arc::make_mut(r).kept_at = Some((start, len as u32));
        }
    }

    /// Check every link, signature and signer from `from` on, a chunk at a time, reading
    /// slimmed records back from `file`, the database file's bytes.
    pub(super) fn verify_from(&self, from: usize, file: &[u8]) -> Result<(), VathiDbError> {
        retire::check(&self.records, from, &self.retired)?;
        let mut all = self.records.clone();
        let (labels, trust) = (self.keys.labels, self.signers());
        let mut start = from;
        while start < all.len() {
            let end = chunk_end(&all, start);
            for r in &mut all[start..end] {
                *r = full(r, file)?;
            }
            verify::verify_range(&all, start, end, labels, &self.salt, trust)?;
            all[start..end].clone_from_slice(&self.records[start..end]);
            start = end;
        }
        Ok(())
    }

    /// Every record in full, for rewriting the file.
    pub(super) fn full_records(&self) -> Result<Vec<Arc<Record>>, VathiDbError> {
        let file = match self.lean {
            0 => Vec::new(),
            _ => self.storage.read(&self.path)?,
        };
        self.records.iter().map(|r| full(r, &file)).collect()
    }
}

/// End of the chunk from `start`: at most `CHUNK` records and `CHUNK_BYTES` read back, and at least one record.
fn chunk_end(records: &[Arc<Record>], start: usize) -> usize {
    let mut bytes = 0u64;
    let limit = (start + CHUNK).min(records.len());
    (start + 1..limit)
        .find(|&i| {
            bytes += records[i - 1].kept_at.map_or(0, |(_, len)| u64::from(len));
            bytes >= CHUNK_BYTES
        })
        .unwrap_or(limit)
}

/// `r` with everything it was written with; a slimmed record is read back from `file`, which
/// must hold exactly the record memory kept the hash of.
fn full(r: &Arc<Record>, file: &[u8]) -> Result<Arc<Record>, VathiDbError> {
    let (Some(_), Some((start, len))) = (r.kept_hash, r.kept_at) else {
        return Ok(r.clone());
    };
    let broken = || VathiDbError::BrokenChain(r.id);
    let bytes = usize::try_from(start)
        .ok()
        .and_then(|s| file.get(s..s.checked_add(len as usize)?))
        .ok_or_else(broken)?;
    match Entry::decode(bytes)? {
        Entry::Record(mut f) if f.hash() == r.hash() => {
            Arc::make_mut(&mut f).kept_at = r.kept_at;
            Ok(f)
        }
        _ => Err(broken()),
    }
}

/// The record id of each entry, if it is a record.
pub(super) fn record_ids(entries: &[Entry]) -> Vec<Option<u64>> {
    let id = |e: &Entry| match e {
        Entry::Record(r) => Some(r.id),
        _ => None,
    };
    entries.iter().map(id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Labels;
    use crate::signing::Identity;

    #[test]
    fn large_slimmed_records_make_short_chunks() {
        let id = Identity::generate();
        let r = Record::new_signed(
            &id,
            Labels::Current,
            &[3; 16],
            0,
            crate::chain::GENESIS,
            "00".into(),
        );
        let sized = |len: u32| {
            let mut r = r.clone();
            r.kept_at = Some((0, len));
            Arc::new(r)
        };
        let big: Vec<_> = (0..10).map(|_| sized(40 << 20)).collect();
        assert_eq!(chunk_end(&big, 0), 2);
        assert_eq!(chunk_end(&big, 9), 10);
        let small: Vec<_> = (0..5000).map(|_| sized(100)).collect();
        assert_eq!(chunk_end(&small, 0), CHUNK);
    }
}
