//! Trusting signers: who may sign records, with which post-quantum keys.

use super::entry::Entry;
use super::key_raise::{KeyRaise, push_pq};
use super::{Store, signers};
use crate::VathiDbError;
use crate::signing::{Level, PublicSigner};
use signers::PqSigner;

impl Store {
    /// Allow another signer, identified by both of its public keys, to sign records.
    pub fn trust(&mut self, signer: &PublicSigner) -> Result<(), VathiDbError> {
        if Level::of_ml_dsa_key(&signer.ml_dsa).is_none() {
            return Err(VathiDbError::InvalidKey(
                "ML-DSA public key has the wrong length".into(),
            ));
        }
        // A retired key stays retired; trusting it again would report success and change nothing.
        if self.is_retired(&signer.ed25519) {
            return Err(VathiDbError::RetiredSigner(hex::encode(signer.ed25519)));
        }
        // A different key for a known signer only counts if it is stronger.
        let add_pq = signers::needs(
            &self.pq,
            &signer.ed25519,
            &signer.ml_dsa,
            Level::of_ml_dsa_key,
        )?;
        let (saved_trusted, saved_pq, saved_disk) = (self.trusted.len(), self.pq.len(), self.disk);
        let mut change = Vec::new();
        if !self.is_trusted(&signer.ed25519) {
            self.trusted.push(signer.ed25519);
            change.push(Entry::Signer {
                public_key: hex::encode(signer.ed25519),
            });
        }
        if add_pq && signers::has_key(&self.pq, &signer.ed25519) {
            return Err(VathiDbError::InvalidKey(format!(
                "signer {} already has an ML-DSA key: a stronger one needs its proof \
                 (KeyRaise::by, then trust_raised) or upgrade_signer",
                hex::encode(signer.ed25519)
            )));
        }
        if add_pq {
            change.push(self.add_pq_key(signer));
        }
        if change.is_empty() {
            return Ok(());
        }
        self.write_change(change).inspect_err(|_| {
            // Undo only if nothing reached the disk, so memory always matches the file.
            if self.disk == saved_disk {
                self.trusted.truncate(saved_trusted);
                self.pq.truncate(saved_pq);
            }
        })
    }

    /// Register a signer's ML-DSA key for records from the current position on.
    pub(super) fn add_pq_key(&mut self, signer: &PublicSigner) -> Entry {
        let since = self.records.len() as u64;
        self.pq.push(PqSigner {
            ed25519: signer.ed25519,
            key: signer.ml_dsa.clone(),
            since,
        });
        Entry::PqSigner {
            public_key: hex::encode(signer.ed25519),
            ml_dsa: hex::encode(&signer.ml_dsa),
            since,
        }
    }

    /// True if this public key may sign records.
    pub fn is_trusted(&self, public_key: &[u8; 32]) -> bool {
        self.trusted.contains(public_key)
    }

    /// Move a trusted signer to a stronger ML-DSA key, with the signer's own proof that it holds
    /// both keys (`KeyRaise::by`). A signer with an SLH-DSA key moves with `upgrade_signer`, which
    /// moves both keys together.
    pub fn trust_raised(&mut self, raise: &KeyRaise) -> Result<(), VathiDbError> {
        let ed = raise.ed25519;
        if !self.is_trusted(&ed) {
            return Err(VathiDbError::UntrustedSigner(hex::encode(ed)));
        }
        if self.is_retired(&ed) {
            return Err(VathiDbError::RetiredSigner(hex::encode(ed)));
        }
        if signers::has_key(&self.slh, &ed) {
            return Err(VathiDbError::InvalidKey(
                "this signer also has an SLH-DSA key: move both with upgrade_signer".into(),
            ));
        }
        if self.pending.is_some() {
            return Err(VathiDbError::Conflict);
        }
        let key = signers::SignerKey {
            ed25519: ed,
            key: raise.ml_dsa.clone(),
            since: self.records.len() as u64,
        };
        let (saved_pq, saved_raises, saved_disk) = (self.pq.len(), self.raises.len(), self.disk);
        push_pq(&mut self.pq, key, Some(raise), &self.salt)?;
        // Kept before the write, as a write that rewrites the file must carry the proof.
        self.raises.push(raise.clone());
        let entry = Entry::PqSigner {
            public_key: hex::encode(ed),
            ml_dsa: hex::encode(&raise.ml_dsa),
            since: self.records.len() as u64,
        };
        self.write_change(vec![raise.entry(), entry])
            .inspect_err(|_| {
                if self.disk == saved_disk {
                    self.pq.truncate(saved_pq);
                    self.raises.truncate(saved_raises);
                }
            })
    }
}
