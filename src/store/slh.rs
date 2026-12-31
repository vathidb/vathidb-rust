//! Turning on SLH-DSA, a third signature whose security rests only on SHA-256.

use super::Store;
use super::entry::Entry;
use super::signers::{self, SignerKey};
use crate::VathiDbError;
use crate::signing::{Identity, Level};

impl Store {
    /// Require SLH-DSA signatures on `signer`'s records from now on. A record then stays
    /// unforgeable unless Ed25519, ML-DSA and SHA-256 are all broken. Writes get slower
    /// and each record grows by about 30 KB at the high level (8 KB at the standard level).
    pub fn enable_slh(&mut self, signer: &Identity) -> Result<(), VathiDbError> {
        self.check_level(signer)?;
        self.add_slh_key(&signer.public_key(), &signer.slh_public_key())
    }

    /// Register another trusted signer's SLH-DSA public key.
    pub fn add_slh_key(&mut self, ed25519: &[u8; 32], key: &[u8]) -> Result<(), VathiDbError> {
        if Level::of_slh_key(key).is_none() {
            return Err(VathiDbError::InvalidKey(
                "SLH-DSA public key has the wrong length".into(),
            ));
        }
        if !self.is_trusted(ed25519) {
            return Err(VathiDbError::UntrustedSigner(hex::encode(ed25519)));
        }
        if self.is_retired(ed25519) {
            return Err(VathiDbError::RetiredSigner(hex::encode(ed25519)));
        }
        // A key at another level than the signer's ML-DSA key could never sign its records.
        if self
            .signer_level(ed25519)
            .is_some_and(|l| Level::of_slh_key(key) != Some(l))
        {
            return Err(VathiDbError::InvalidKey(format!(
                "SLH-DSA key is not at the level of signer {}'s ML-DSA key",
                hex::encode(ed25519)
            )));
        }
        if !signers::needs(&self.slh, ed25519, key, Level::of_slh_key)? {
            return Ok(());
        }
        let since = self.records.len() as u64;
        self.slh.push(SignerKey {
            ed25519: *ed25519,
            key: key.to_vec(),
            since,
        });
        let entry = Entry::SlhSigner {
            public_key: hex::encode(ed25519),
            slh: hex::encode(key),
            since,
        };
        let saved_disk = self.disk;
        self.write_change(vec![entry]).inspect_err(|_| {
            if self.disk == saved_disk {
                self.slh.pop();
            }
        })
    }

    /// True if `signer`'s records need an SLH-DSA signature.
    pub fn slh_enabled(&self, signer: &[u8; 32]) -> bool {
        signers::has_key(&self.slh, signer)
    }
}
