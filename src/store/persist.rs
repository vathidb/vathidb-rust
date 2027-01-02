//! Writing changes: append the new entries plus a commit, or write a full log the first time.

use super::KeyRaise;
use super::entry::Entry;
use super::lock::FileLock;
use super::on_disk::OnDisk;
use super::{FORMAT_VERSION, Store, lean, log};
use crate::VathiDbError;
use crate::encoding::encode_keys;
use sha2::{Digest, Sha256};

impl Store {
    /// Make `change` durable. The in-memory state must already include it.
    pub(super) fn write_change(&mut self, change: Vec<Entry>) -> Result<(), VathiDbError> {
        if let Some(pending) = &mut self.pending {
            pending.extend(change);
            return Ok(());
        }
        // A caller that already holds the lock, such as a keyring change, keeps it for this write.
        let _lock = (!self.lock_held)
            .then(|| FileLock::acquire(&self.path))
            .transpose()?;
        // Writing over another process's changes would silently erase them.
        let before = OnDisk::read(&*self.storage, &self.path)?;
        if before != self.disk && Some(before) != self.cut {
            return Err(VathiDbError::Conflict);
        }
        // A rotation rewrites the file, so every commit is sealed with the new keys.
        let had_checkpoint = self.checkpointed > 0;
        let adds_records = !change.is_empty();
        let saved = [
            self.epochs.len(),
            self.trusted.len(),
            self.pq.len(),
            self.slh.len(),
        ];
        if self.log_end.is_none() {
            self.start_pending_epoch()?;
        }
        self.save(change).inspect_err(|_| {
            if self.disk == before {
                self.undo_epoch(saved);
            }
        })?;
        self.keep_lean();
        // The log is written first, so a crash leaves the anchor behind, never ahead.
        let anchored = self.update_anchor();
        anchored.map_err(|e| VathiDbError::SavedNotAnchored(e.to_string()))?;
        // A rewrite drops the checkpoint; with new records the next waits until they are indexed.
        if had_checkpoint && self.checkpointed == 0 {
            match adds_records {
                true => self.checkpoint_lost = true,
                false => drop(self.write_checkpoint()),
            }
        }
        Ok(())
    }

    /// Append `change` with a commit, or write the whole file. Once the bytes are in the file,
    /// `disk` says so and memory keeps them, even if the sync after it fails.
    fn save(&mut self, mut change: Vec<Entry>) -> Result<(), VathiDbError> {
        self.council_ready()?;
        change.splice(0..0, self.new_approvals());
        let root = self.catch_up_frontier().root();
        let mut header = self.header(FORMAT_VERSION);
        header.root = Some(root);
        let tag = header.seal(&self.keys.mac)?;
        let commit = || Entry::Commit {
            tag: tag.clone(),
            root: Some(hex::encode(root)),
        };
        // After a failed sync the kernel may have dropped those pages, so append no more: rewrite.
        if let Some(end) = self.log_end.filter(|_| !self.sync_failed) {
            let ids = lean::record_ids(&change);
            let payloads = encode(std::mem::take(&mut change), commit())?;
            let starts = log::starts(self.frames, end, &payloads);
            let bytes = log::framed(self.frames, &payloads);
            let appended = log::append(&*self.storage, &self.path, end, &bytes);
            // A failed append still cut off any torn tail; that cut is ours, not another program's.
            self.cut = match &appended {
                Err(_) => OnDisk::read(&*self.storage, &self.path).ok(),
                Ok(_) => None,
            };
            self.disk = appended?;
            self.place(&ids, &starts, &lens(&payloads));
            self.log_end = Some(self.disk.len());
            self.council.written = self.council.approvals.len();
            self.verified.update(&bytes);
            // Rewritten at once, under the lock, so nobody sees records the disk may have dropped.
            match self.storage.sync_data(&self.path) {
                Ok(()) => return Ok(()),
                Err(_) => self.sync_failed = true,
            }
        }
        // New store, an older file being upgraded, or a failed sync: write everything once.
        drop(change);
        let all = self.all_entries()?;
        let ids = lean::record_ids(&all);
        let entries = encode(all, commit())?;
        let (disk, bytes) = log::create(&*self.storage, &self.path, self.keys.labels, &entries)?;
        // The whole file is this store's now; a cut from an earlier failed append no longer is.
        (self.disk, self.cut) = (disk, None);
        self.verified = Sha256::new().chain_update(&bytes);
        let starts = log::starts(log::Frames::Checked, log::MAGIC_LEN as u64, &entries);
        self.place(&ids, &starts, &lens(&entries));
        self.frames = log::Frames::Checked;
        self.log_end = Some(self.disk.len());
        self.council.written = self.council.approvals.len();
        // A rewritten file no longer matches the old checkpoint.
        self.checkpointed = 0;
        self.sync_failed = true;
        self.storage.sync_parent(&self.path)?;
        self.sync_failed = false;
        Ok(())
    }

    /// The full state as log entries, for a new or upgraded file.
    fn all_entries(&self) -> Result<Vec<Entry>, VathiDbError> {
        let init = Entry::Init {
            version: FORMAT_VERSION,
            salt: hex::encode(self.salt),
            kdf: self.kdf,
            labels: self.keys.labels.tag(),
        };
        let slots = self.slots.iter().cloned().map(Entry::KeySlot);
        let epochs = self.epochs.iter().map(|e| Entry::KeyEpoch {
            since: e.since,
            previous: e.previous.clone(),
        });
        let signers = encode_keys(&self.trusted)
            .into_iter()
            .map(|public_key| Entry::Signer { public_key });
        // Each raised key's proof goes just before it.
        let pq = self.pq.iter().flat_map(|p| {
            let mut raises = self.raises.iter().rev();
            let proof = raises.find(|r| r.ed25519 == p.ed25519 && r.ml_dsa == p.key);
            proof
                .map(KeyRaise::entry)
                .into_iter()
                .chain([Entry::PqSigner {
                    public_key: hex::encode(p.ed25519),
                    ml_dsa: hex::encode(&p.key),
                    since: p.since,
                }])
        });
        let slh = self.slh.iter().map(|k| Entry::SlhSigner {
            public_key: hex::encode(k.ed25519),
            slh: hex::encode(&k.key),
            since: k.since,
        });
        let retired = self.retired.iter().map(|k| Entry::SignerRetired {
            public_key: hex::encode(k.ed25519),
            until: k.since,
        });
        let grants = super::grants::entries(&self.grants);
        let full = self.full_records()?;
        let records = full.iter().map(|r| Entry::Record(std::sync::Arc::clone(r)));
        let seals = self.seals.iter().cloned().map(Entry::Seal);
        Ok(std::iter::once(init)
            .chain(slots)
            .chain(epochs)
            .chain(signers)
            .chain(pq)
            .chain(slh)
            .chain(retired)
            .chain(grants)
            .chain(self.council_entries())
            .chain(records)
            .chain(seals)
            .collect())
    }
}

fn encode(entries: Vec<Entry>, commit: Entry) -> Result<Vec<Vec<u8>>, VathiDbError> {
    entries.iter().chain([&commit]).map(Entry::encode).collect()
}

fn lens(payloads: &[Vec<u8>]) -> Vec<usize> {
    payloads.iter().map(Vec::len).collect()
}
