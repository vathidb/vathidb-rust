//! Checkpoints: a sealed note of how much of the log open has already verified, and the
//! document index at that point, so the next open checks only what came after it.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Store, storage};
use crate::VathiDbError;
use crate::crypto::{self, Key, padding};
use crate::docs::op::{Action, DocOp};
use crate::encoding::decode_hex;
use crate::merkle::Frontier;

/// Ending added to the database's file name for its checkpoint file.
pub const CHECKPOINT_EXT: &str = "vathidb-ckpt";
/// A checkpoint is written automatically once this many records follow the last one, or a
/// sixteenth of the records if that is more.
pub const CHECKPOINT_EVERY: usize = 1000;

/// Records to wait before the next automatic checkpoint. A checkpoint holds the whole state, so
/// a fixed gap would make each write cost more as the store grows; a gap that grows with the
/// store keeps the average cost per write the same, and open still checks at most 1/16 of it.
fn checkpoint_gap(every: usize, records: usize) -> usize {
    every.max(records / 16)
}
/// Smallest padded checkpoint body, above its fixed fields, so a small index shows no size at all.
const CHECKPOINT_MIN: usize = 4096;

/// What a checkpoint holds; the whole file is encrypted and authenticated.
#[derive(Serialize, Deserialize)]
pub(super) struct Body {
    /// Records already verified.
    pub(super) records: usize,
    /// Log length at the commit after those records.
    pub(super) log_len: u64,
    /// SHA-256 of the first `log_len` bytes, so the checkpoint fits only this exact log.
    pub(super) prefix: String,
    /// Document operations among those records: id, put (or delete), collection, key.
    pub(super) docs: Vec<(u64, bool, String, String)>,
    /// Merkle subtree roots over those records, largest first; absent in older checkpoints.
    #[serde(default)]
    pub(super) peaks: Vec<String>,
    /// Records searched for keyring marks and the newest among them, so open need not decrypt back to it.
    #[serde(default)]
    pub(super) marks: Option<(usize, Option<(u64, String)>)>,
}

/// The checkpoint file of the database at `path`.
pub fn checkpoint_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(CHECKPOINT_EXT);
    PathBuf::from(name)
}

impl Store {
    /// Write a checkpoint covering every committed record, so the next open checks only
    /// records written after it. Files in an older format get one after their next write.
    pub fn checkpoint(&mut self) -> Result<(), VathiDbError> {
        // Two programs writing at once would rename each other's temp file away.
        let _lock = super::lock::FileLock::acquire(&self.path)?;
        // A file changed by another program or put back from a backup is not what this index holds.
        let now = super::on_disk::OnDisk::read(&*self.storage, &self.path)?;
        if now != self.disk && Some(now) != self.cut {
            return Err(VathiDbError::Conflict);
        }
        self.write_checkpoint()
    }

    /// `checkpoint`, for a caller that already holds the lock.
    pub(super) fn write_checkpoint(&mut self) -> Result<(), VathiDbError> {
        let Some(log_len) = self.log_end else {
            return Ok(());
        };
        let body = Body {
            records: self.records.len(),
            log_len,
            prefix: hex::encode(self.verified.clone().finalize()),
            docs: self.docs.ops(),
            peaks: self
                .catch_up_frontier()
                .peaks()
                .iter()
                .map(hex::encode)
                .collect(),
            marks: self
                .marks_searched()
                .filter(|(n, _)| *n <= self.records.len()),
        };
        // Padding hides the exact length of the document keys and collection names inside.
        let plain = padding::pad_at_least(&serde_json::to_vec(&body)?, CHECKPOINT_MIN);
        let sealed =
            crypto::encrypt_for(self.is_fips(), &self.checkpoint_key()?, &plain, &self.salt)?;
        storage::replace(&*self.storage, &checkpoint_path(&self.path), &sealed)?;
        self.checkpointed = body.records;
        Ok(())
    }

    /// Best effort after a record and its index entry are written: a failed checkpoint only
    /// makes the next open slower.
    pub(super) fn checkpoint_if_due(&mut self) {
        // Inside a batch the log does not hold the newest records yet.
        if self.pending.is_some() {
            return;
        }
        let since = self.checkpointed.max(self.checkpoint_failed_at);
        // The gap grows with the store from the last try, failed or not, so failures cost less as it grows.
        let gap = checkpoint_gap(self.checkpoint_every, since);
        let due = std::mem::take(&mut self.checkpoint_lost) || self.records.len() >= since + gap;
        if due && self.checkpoint().is_err() {
            // Trying at every write would reread the whole file each time.
            self.checkpoint_failed_at = self.records.len();
        }
    }

    /// Records covered by a valid checkpoint for the log `bytes`, with the document index
    /// restored up to them; 0 if there is none, or it does not match this exact log.
    pub(super) fn use_checkpoint(&mut self, bytes: &[u8]) -> usize {
        let Some(body) = self.read_checkpoint(bytes) else {
            return 0;
        };
        for (id, put, collection, key) in &body.docs {
            let action = if *put { Action::Put } else { Action::Delete };
            let op = DocOp {
                action,
                collection,
                key,
                body: &[],
            };
            if self.docs_mut().apply(*id, &op).is_err() {
                self.docs = Default::default();
                return 0;
            }
        }
        self.checkpointed = body.records;
        self.use_checkpoint_peaks(&body);
        if let Some((n, newest)) = body.marks.clone().filter(|(n, _)| *n <= body.records) {
            self.resume_marks(n, newest);
        }
        body.records
    }

    /// Start the Merkle frontier from the checkpoint, so the next commit needs no pass over
    /// the records it covers; a bad or missing list just means that pass happens.
    fn use_checkpoint_peaks(&mut self, body: &Body) {
        let peaks: Option<Vec<[u8; 32]>> = body.peaks.iter().map(|p| decode_hex::<32>(p)).collect();
        let last = body.records.checked_sub(1).map(|i| self.records[i].hash());
        if let Some(f) = peaks.and_then(|p| Frontier::from_peaks(body.records as u64, p, last)) {
            self.frontier = f;
        }
    }

    pub(super) fn read_checkpoint(&self, bytes: &[u8]) -> Option<Body> {
        let log_end = self.log_end?;
        let sealed = self.storage.read(&checkpoint_path(&self.path)).ok()?;
        let plain = crypto::decrypt_for(
            self.is_fips(),
            &self.checkpoint_key().ok()?,
            &sealed,
            &self.salt,
        )
        .ok()?;
        // Checkpoints written before padding end with the JSON itself.
        let plain = padding::unpad(plain.clone()).unwrap_or(plain);
        let body: Body = serde_json::from_slice(&plain).ok()?;
        let prefix = bytes.get(..usize::try_from(body.log_len).ok()?)?;
        let fits = body.log_len <= log_end
            && body.records <= self.records.len()
            && body.docs.iter().all(|d| (d.0 as usize) < body.records)
            && hex::encode(Sha256::digest(prefix)) == body.prefix;
        fits.then_some(body)
    }

    /// True if the checkpoint file decrypts with this database's keys, whatever log it fits.
    pub(super) fn checkpoint_opens(&self) -> bool {
        let sealed = self.storage.read(&checkpoint_path(&self.path));
        let key = self.checkpoint_key();
        matches!((sealed, key), (Ok(s), Ok(k)) if crypto::decrypt_for(self.is_fips(), &k, &s, &self.salt).is_ok())
    }

    fn checkpoint_key(&self) -> Result<Key, VathiDbError> {
        self.keys
            .enc
            .subkey(&self.keys.labels.label("v1 checkpoint"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;

    #[test]
    fn open_starts_after_the_records_a_checkpoint_covers() {
        let path = std::env::temp_dir().join(format!("vathidb-ckpt-unit-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let open = || {
            Store::options()
                .kdf(KdfParams::MINIMUM)
                .open(&path, b"Pooja-Gosika-pass-2026")
        };
        let mut s = open().unwrap();
        let pooja = s.owner_identity();
        s.put(&pooja, b"one").unwrap();
        s.insert(&pooja, "people", "pooja", b"Pooja").unwrap();
        s.checkpoint().unwrap();
        s.put(&pooja, b"three").unwrap();
        drop(s);
        let s = open().unwrap();
        assert_eq!(s.checkpointed, 2);
        let mut s2 = open().unwrap();
        s2.docs = Default::default();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(s2.use_checkpoint(&bytes), 2);
        assert_eq!(s2.docs.latest("people", "pooja"), Some(1));
        let _ = std::fs::remove_file(checkpoint_path(&path));
    }

    #[test]
    fn an_automatic_checkpoint_includes_the_document_just_written() {
        let path = std::env::temp_dir().join(format!("vathidb-ckpt-auto-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let open = || {
            Store::options()
                .kdf(KdfParams::MINIMUM)
                .open(&path, b"Pooja-Gosika-pass-2026")
        };
        let mut s = open().unwrap();
        s.checkpoint_every = 1;
        let pooja = s.owner_identity();
        s.insert(&pooja, "people", "pooja", b"Pooja").unwrap();
        drop(s);
        let s = open().unwrap();
        assert_eq!(s.checkpointed, 1);
        assert_eq!(s.keys("people"), vec!["pooja"]);
        let _ = std::fs::remove_file(checkpoint_path(&path));
    }

    #[test]
    fn the_checkpoint_gap_grows_with_the_store() {
        assert_eq!(checkpoint_gap(1000, 0), 1000);
        assert_eq!(checkpoint_gap(1000, 16_000), 1000);
        assert_eq!(checkpoint_gap(1000, 1_600_000), 100_000);
        // Each checkpoint's cost is paid by the 1/16 written before it, so n writes cost O(n).
        let (mut at, mut work, n) = (0usize, 0usize, 10_000_000);
        while at < n {
            at += checkpoint_gap(1000, at);
            work += at;
        }
        assert!(work < 20 * n, "{work}");
    }

    #[test]
    fn a_checkpoint_written_before_padding_is_still_used() {
        let path = std::env::temp_dir().join(format!("vathidb-ckpt-old-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let open = || {
            Store::options()
                .kdf(KdfParams::MINIMUM)
                .open(&path, b"Pooja-Gosika-pass-2026")
        };
        let mut s = open().unwrap();
        let pooja = s.owner_identity();
        s.insert(&pooja, "people", "pooja", b"Pooja").unwrap();
        s.checkpoint().unwrap();
        let (key, salt) = (s.checkpoint_key().unwrap(), s.salt);
        drop(s);
        let ckpt = checkpoint_path(&path);
        let sealed = std::fs::read(&ckpt).unwrap();
        let padded = crypto::decrypt_layered(&key, &sealed, &salt).unwrap();
        let plain = padding::unpad(padded).unwrap();
        std::fs::write(&ckpt, crypto::encrypt_layered(&key, &plain, &salt).unwrap()).unwrap();
        let s = open().unwrap();
        assert_eq!(s.checkpointed, 1);
        assert_eq!(s.keys("people"), vec!["pooja"]);
        let _ = std::fs::remove_file(ckpt);
    }
}
