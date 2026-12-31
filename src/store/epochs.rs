//! Key epochs: a new random root secret for every record written from then on.
//! Each epoch entry keeps the previous root, encrypted with the new keys, so older records stay
//! readable with the current secret, while an old password or old root opens nothing newer.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::slots::{self, Secret, SlotKind};
use std::sync::Arc;

use super::Store;
use super::memlock::Held;
use crate::crypto::{self, Keys, RecoveryKey};
use crate::encoding::decode_hex_vec;
use crate::signing::Identity;
use crate::{Labels, VathiDbError};

/// The keys that encrypted the records before `since`, kept to read them.
#[derive(Clone)]
pub(super) struct Epoch {
    /// First record encrypted with the next epoch's keys.
    pub since: u64,
    /// This epoch's root, encrypted with the next epoch's keys, in hex.
    pub previous: String,
    pub keys: Arc<Held>,
}

/// Binds a sealed root to its database and position.
fn aad(labels: Labels, db: &[u8], since: u64) -> Vec<u8> {
    let db = hex::encode(db);
    format!("{} key epoch v1|db={db}|since={since}", labels.name()).into_bytes()
}

/// `old`'s root, encrypted with `new`.
fn seal(old: &Keys, new: &Keys, db: &[u8], since: u64, fips: bool) -> Result<String, VathiDbError> {
    let aad = aad(new.labels, db, since);
    let key = new.enc.subkey(&aad)?;
    Ok(hex::encode(crypto::encrypt_for(
        fips, &key, &old.root, &aad,
    )?))
}

/// The keys of every earlier epoch, each unlocked with the keys of the one after it.
pub(super) fn unlock(
    sealed: Vec<(u64, String)>,
    current: &Keys,
    db: &[u8],
    fips: bool,
) -> Result<Vec<Epoch>, VathiDbError> {
    let mut out: Vec<Epoch> = Vec::with_capacity(sealed.len());
    for (since, previous) in sealed.into_iter().rev() {
        let newer = out.last().map_or(current, |e| &*e.keys);
        let aad = aad(current.labels, db, since);
        let ct = decode_hex_vec(&previous).ok_or(VathiDbError::Authentication)?;
        let root = open_root(&newer.enc.subkey(&aad)?, &ct, &aad, fips)?;
        let root = Zeroizing::new(
            <[u8; 32]>::try_from(root.as_slice()).map_err(|_| VathiDbError::Authentication)?,
        );
        let keys = Held::new(Keys::from_root(&root, db, current.labels)?);
        out.push(Epoch {
            since,
            previous,
            keys,
        });
    }
    out.reverse();
    Ok(out)
}

/// An epoch entry has no cipher label: roots sealed before AES-256-GCM-SIV used AES-256-GCM
/// inside, so try the current scheme first, then the earlier one.
fn open_root(
    key: &crypto::Key,
    ct: &[u8],
    aad: &[u8],
    fips: bool,
) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    if fips {
        return crypto::decrypt_for(true, key, ct, aad).map_err(|_| VathiDbError::Authentication);
    }
    crypto::decrypt_layered(key, ct, aad)
        .or_else(|_| crypto::decrypt_as(Some(crypto::LAYERED), key, ct, aad))
        .map_err(|_| VathiDbError::Authentication)
}

/// Canonical text for the header tag: each epoch's start and a hash of its sealed root.
pub(super) fn label<'a>(epochs: impl Iterator<Item = (u64, &'a str)>) -> String {
    epochs
        .map(|(since, previous)| {
            let digest = hex::encode(Sha256::digest(previous.as_bytes()));
            format!("{since}:{digest}")
        })
        .collect::<Vec<_>>()
        .join(",")
}

impl Store {
    /// Start new keys for every record written from now on, with a new owner identity, and
    /// rewrite the file. Older records stay readable; the old root secret, or an old password
    /// that derived it, reads none of the new ones. A recovery key is replaced by the one
    /// returned. While a key file is required use `rotate_keys_with_key_file`; this fails with
    /// `KeyFileInUse`. If only the rollback anchor update fails, the new keys are saved: call
    /// `add_recovery_key` for a new one.
    pub fn rotate_keys(&mut self, password: &[u8]) -> Result<Option<RecoveryKey>, VathiDbError> {
        if self.uses_key_file() {
            return Err(VathiDbError::KeyFileInUse);
        }
        self.rotate(Secret::Password(password))
    }

    /// `rotate_keys` for a database that needs its key file as well as the password; the new
    /// keys need the same key file.
    pub fn rotate_keys_with_key_file(
        &mut self,
        password: &[u8],
        key_file: &crate::crypto::KeyFile,
    ) -> Result<Option<RecoveryKey>, VathiDbError> {
        self.rotate(Secret::PasswordAndKeyFile(password, key_file))
    }

    fn rotate(&mut self, secret: Secret<'_>) -> Result<Option<RecoveryKey>, VathiDbError> {
        self.owner_only()?;
        let current: Vec<_> = self.slots.iter().collect();
        let (root, _) = slots::unlock(&current, &self.salt, &secret, self.keys.labels)?;
        if !crate::crypto::ct_eq(&root[..], &self.slot_root()[..]) {
            return Err(VathiDbError::Authentication);
        }
        let recovery = self
            .key_slots()
            .contains(&SlotKind::Recovery)
            .then(RecoveryKey::generate);
        let (old_slots, old_root) = (self.slots.clone(), self.next_root.take());
        self.next_root = Some(self.rotation_root());
        let mut new_slots = vec![self.new_slot(&secret)?];
        if let Some(key) = &recovery {
            new_slots.push(self.new_slot(&Secret::Recovery(key))?);
        }
        self.slots = new_slots;
        // The old owner signs nothing from here on, so the old keys can't extend the log.
        let old_owner = self.owner_identity().public_key();
        let retired = self.retired.len();
        if !self.is_retired(&old_owner) {
            let since = self.records.len() as u64;
            let ed25519 = old_owner;
            let key = Vec::new();
            self.retired.push(super::signers::SignerKey {
                ed25519,
                key,
                since,
            });
        }
        let (old_end, before) = (self.log_end, self.disk);
        self.log_end = None;
        let written = self.write_change(Vec::new());
        // Once the new keys are in force, the keyring moves to them too.
        let resealed = match self.disk != before {
            true => self.reseal_keyring(),
            false => Ok(()),
        };
        match written.and(resealed) {
            Ok(()) => Ok(recovery),
            Err(e) => {
                // Nothing written: put everything back.
                if self.disk == before {
                    self.retired.truncate(retired);
                    self.slots = old_slots;
                    let refused = std::mem::replace(&mut self.next_root, old_root);
                    self.keep_rotation_root(refused);
                    self.log_end = old_end;
                }
                Err(with_new_key(e, recovery, self.disk != before))
            }
        }
    }

    /// The root the key slots hold: the pending one if a new epoch starts at the next write.
    pub(super) fn slot_root(&self) -> &[u8; 32] {
        self.next_root.as_deref().unwrap_or(&self.keys.root)
    }

    /// Every epoch's anchor key, oldest first: the anchor is saved under the last, and an anchor
    /// under any of them is read, so a crash between a rotation and the next save can't lock
    /// the database.
    pub(super) fn anchor_keys(&self) -> Vec<&[u8; 32]> {
        let older = self.epochs.iter().map(|e| &e.keys.anchor_mac);
        older.chain([&self.keys.anchor_mac]).collect()
    }

    /// Before a file is rewritten, records written from now on use the pending root's keys.
    pub(super) fn start_epoch_before_write(&mut self) -> Result<(), VathiDbError> {
        if self.log_end.is_none() {
            self.start_pending_epoch()?;
        }
        Ok(())
    }

    /// Switch to the pending root, keeping the current keys for the records written so far.
    pub(super) fn start_pending_epoch(&mut self) -> Result<(), VathiDbError> {
        let Some(root) = self.next_root.take() else {
            return Ok(());
        };
        let new = Held::new(Keys::from_root(&root, &self.salt, self.keys.labels)?);
        let since = self.records.len() as u64;
        // The new owner keeps the old owner's strength: its level and SLH-DSA, if it had it.
        let old = self.owner_identity();
        let had_slh = super::signers::has_key(&self.slh, &old.public_key());
        let previous = seal(&self.keys, &new, &self.salt, since, self.is_fips())?;
        let keys = std::mem::replace(&mut self.keys, new);
        self.epochs.push(Epoch {
            since,
            previous,
            keys,
        });
        // The new root gives a new owner identity, trusted from here on.
        let identity =
            Identity::from_seed(&self.keys.owner_seed, self.keys.labels).at_level(old.level());
        let owner = identity.public();
        if !self.is_trusted(&owner.ed25519) {
            self.trusted.push(owner.ed25519);
        }
        if !super::signers::has_key(&self.pq, &owner.ed25519) {
            self.add_pq_key(&owner);
        }
        if had_slh && !super::signers::has_key(&self.slh, &owner.ed25519) {
            self.slh.push(super::signers::SignerKey {
                ed25519: owner.ed25519,
                key: identity.slh_public_key(),
                since,
            });
        }
        Ok(())
    }

    /// Back to the keys in use when there were `epochs` epochs, `trusted` signers, `pq` keys
    /// and `slh` keys, after a write that started a new epoch did not reach the disk.
    pub(super) fn undo_epoch(&mut self, [epochs, trusted, pq, slh]: [usize; 4]) {
        if self.epochs.len() <= epochs {
            return;
        }
        if let Some(e) = self.epochs.pop() {
            let new = std::mem::replace(&mut self.keys, e.keys);
            self.next_root = Some(Zeroizing::new(new.root));
            let owner = self.owner_identity().public_key();
            self.retired
                .retain(|r| !(r.ed25519 == owner && r.since == e.since));
            self.trusted.truncate(trusted);
            self.pq.truncate(pq);
            self.slh.truncate(slh);
        }
    }
}

/// Once the file holds a new recovery key, a failure after that must hand the key over: the
/// old one no longer opens the file.
pub(super) fn with_new_key(
    e: VathiDbError,
    key: Option<RecoveryKey>,
    written: bool,
) -> VathiDbError {
    match (key, written) {
        (Some(key), true) => VathiDbError::NewKeyNotFinished(Box::new(key), e.to_string()),
        _ => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_root_sealed_before_gcm_siv_still_unlocks() {
        let labels = Labels::ALL[0];
        let (db, since) = (b"Pooja's database", 7);
        let old = Keys::from_root(&[1; 32], db, labels).unwrap();
        let new = Keys::from_root(&[2; 32], db, labels).unwrap();
        let aad = aad(labels, db, since);
        let key = new.enc.subkey(&aad).unwrap();
        for sealed in [
            seal(&old, &new, db, since, false).unwrap(),
            hex::encode(crypto::encrypt_gcm(&key, &old.root, &aad).unwrap()),
        ] {
            let epochs = unlock(vec![(since, sealed)], &new, db, false).unwrap();
            assert_eq!(epochs[0].keys.root, old.root);
        }
        let wrong = Keys::from_root(&[3; 32], db, labels).unwrap();
        let sealed = seal(&old, &new, db, since, false).unwrap();
        assert!(unlock(vec![(since, sealed)], &wrong, db, false).is_err());
    }
}
