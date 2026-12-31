//! Proof that a signer holds a stronger ML-DSA key it moves to: the new key and the old one both
//! sign the change, so a password holder can't give a signer a key of his own.

use super::entry::Entry;
use super::signers::{self, SignerKey};
use crate::VathiDbError;
use crate::signing::{Identity, Level, pq};

/// Context of both signatures.
const CONTEXT: &[u8] = b"vathidb key raise v1";

/// A signer's proof that it holds both its old ML-DSA key and the stronger one it moves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRaise {
    /// The signer's Ed25519 key, which names it.
    pub ed25519: [u8; 32],
    /// The stronger ML-DSA public key.
    pub ml_dsa: Vec<u8>,
    /// Signature by the stronger key.
    pub new_sig: Vec<u8>,
    /// Signature by the key it replaces.
    pub old_sig: Vec<u8>,
}

fn message(salt: &[u8], ed25519: &[u8; 32], old: &[u8], new: &[u8]) -> Vec<u8> {
    format!(
        "vathidb key raise v1|db={}|signer={}|old={}|new={}",
        hex::encode(salt),
        hex::encode(ed25519),
        hex::encode(old),
        hex::encode(new)
    )
    .into_bytes()
}

impl KeyRaise {
    /// Made by the signer itself, now at its stronger level, moving up from level `from`, for the
    /// database with `salt`. The owner passes it to `Store::trust_raised`.
    pub fn by(signer: &Identity, from: Level, salt: &[u8]) -> KeyRaise {
        let old = signer.at_level(from);
        let ml_dsa = signer.public().ml_dsa;
        let msg = message(salt, &signer.public_key(), &old.public().ml_dsa, &ml_dsa);
        KeyRaise {
            ed25519: signer.public_key(),
            new_sig: signer.sign_pq(&msg, CONTEXT),
            old_sig: old.sign_pq(&msg, CONTEXT),
            ml_dsa,
        }
    }

    fn holds(&self, salt: &[u8], old: &[u8]) -> bool {
        let msg = message(salt, &self.ed25519, old, &self.ml_dsa);
        pq::verify(&self.ml_dsa, &msg, &self.new_sig, CONTEXT)
            && pq::verify(old, &msg, &self.old_sig, CONTEXT)
    }

    pub(super) fn entry(&self) -> Entry {
        Entry::KeyRaise {
            public_key: hex::encode(self.ed25519),
            ml_dsa: hex::encode(&self.ml_dsa),
            new_sig: hex::encode(&self.new_sig),
            old_sig: hex::encode(&self.old_sig),
        }
    }

    pub(super) fn from_entry(entry: &Entry) -> Result<KeyRaise, VathiDbError> {
        let Entry::KeyRaise {
            public_key,
            ml_dsa,
            new_sig,
            old_sig,
        } = entry
        else {
            return Err(VathiDbError::Corrupt(0));
        };
        let hex = |s: &str| hex::decode(s).map_err(|_| VathiDbError::Authentication);
        Ok(KeyRaise {
            ed25519: signers::key32(public_key)?,
            ml_dsa: hex(ml_dsa)?,
            new_sig: hex(new_sig)?,
            old_sig: hex(old_sig)?,
        })
    }
}

/// Add a signer's ML-DSA key: a key that replaces one the signer has needs `proof` from it.
pub fn push_pq(
    keys: &mut Vec<SignerKey>,
    key: SignerKey,
    proof: Option<&KeyRaise>,
    salt: &[u8],
) -> Result<(), VathiDbError> {
    let old = signers::newest(keys, &key.ed25519);
    // A proof belongs to this exact key of a signer that had one; a stray proof is refused too.
    let proven = match (old, proof) {
        (None, None) => true,
        (Some(old), Some(p)) => {
            p.ed25519 == key.ed25519 && p.ml_dsa == key.key && p.holds(salt, &old.key)
        }
        _ => false,
    };
    if !proven {
        return Err(VathiDbError::InvalidKey(format!(
            "signer {}'s ML-DSA key and its key_raise proof do not match",
            hex::encode(key.ed25519)
        )));
    }
    signers::push(keys, key, Level::of_ml_dsa_key)
}
