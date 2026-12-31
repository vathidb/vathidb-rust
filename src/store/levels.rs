//! Raising a signer's post-quantum keys to a stronger level, which can't be undone.

use super::Store;
use super::entry::Entry;
use super::key_raise::{KeyRaise, push_pq};
use super::signers::{self, SignerKey};
use crate::VathiDbError;
use crate::signing::{Identity, Level};

impl Store {
    /// The level of `signer`'s newest ML-DSA key, if it has one.
    pub fn signer_level(&self, signer: &[u8; 32]) -> Option<Level> {
        signers::newest(&self.pq, signer).and_then(|k| Level::of_ml_dsa_key(&k.key))
    }

    /// Sign `signer`'s records from now on with its keys at `signer.level()`: ML-DSA-87 and,
    /// if it uses SLH-DSA, SLH-DSA-SHA2-256s at `Level::High`. Older records keep their keys.
    /// A level never goes down, so this fails unless `signer` is stronger than its keys now.
    pub fn upgrade_signer(&mut self, signer: &Identity) -> Result<(), VathiDbError> {
        let ed25519 = signer.public_key();
        if !self.is_trusted(&ed25519) {
            return Err(VathiDbError::UntrustedSigner(hex::encode(ed25519)));
        }
        if self.is_retired(&ed25519) {
            return Err(VathiDbError::RetiredSigner(hex::encode(ed25519)));
        }
        if self.pending.is_some() {
            return Err(VathiDbError::Conflict);
        }
        let since = self.records.len() as u64;
        let key = |key: Vec<u8>| SignerKey {
            ed25519,
            key,
            since,
        };
        let (saved_pq, saved_slh, saved_disk) = (self.pq.len(), self.slh.len(), self.disk);
        let saved_raises = self.raises.len();
        let ml_dsa = signer.public().ml_dsa;
        // The signer proves it holds both keys; a signer with no key yet needs no proof.
        let from = self.signer_level(&ed25519);
        let proof = from.map(|from| KeyRaise::by(signer, from, &self.salt));
        let mut change: Vec<Entry> = proof.iter().map(KeyRaise::entry).collect();
        change.push(Entry::PqSigner {
            public_key: hex::encode(ed25519),
            ml_dsa: hex::encode(&ml_dsa),
            since,
        });
        let mut result = push_pq(&mut self.pq, key(ml_dsa), proof.as_ref(), &self.salt);
        if result.is_ok() && signers::has_key(&self.slh, &ed25519) {
            let slh = signer.slh_public_key();
            change.push(Entry::SlhSigner {
                public_key: hex::encode(ed25519),
                slh: hex::encode(&slh),
                since,
            });
            result = signers::push(&mut self.slh, key(slh), Level::of_slh_key);
        }
        let undo = |s: &mut Self| {
            if s.disk == saved_disk {
                s.pq.truncate(saved_pq);
                s.slh.truncate(saved_slh);
                s.raises.truncate(saved_raises);
            }
        };
        // Kept before the write, as a write that rewrites the file must carry the proof.
        self.raises.extend(proof);
        if let Err(e) = result {
            undo(self);
            return Err(e);
        }
        self.write_change(change).inspect_err(|_| undo(self))
    }

    /// Refuse a write by `author` if its keys are weaker than this store requires, or than the
    /// keys it has registered.
    pub(super) fn check_level(&self, author: &Identity) -> Result<(), VathiDbError> {
        let have = self.signer_level(&author.public_key());
        if author.level() < self.min_level || have.is_some_and(|l| l != author.level()) {
            return Err(VathiDbError::WeakSigner(hex::encode(author.public_key())));
        }
        Ok(())
    }
}
