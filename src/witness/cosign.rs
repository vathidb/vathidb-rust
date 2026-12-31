//! Cosignatures: a witness signs each anchored (count, Merkle root) it accepted, with Ed25519
//! and ML-DSA-65, so anyone holding its public keys can check later that it saw that state.
//! The Ed25519 signature is a standard checkpoint cosignature (C2SP tlog-cosignature v1).

use serde::{Deserialize, Serialize};

use super::note;
use crate::VathiDbError;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::signing::{self, Identity, PublicSigner, pq};

/// ML-DSA context for cosignatures, so they can't pass as any other signature.
const CONTEXT: &[u8] = b"vathidb cosign";

/// A witness's signature on one database state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cosignature {
    /// The witness's Ed25519 public key.
    pub witness: [u8; 32],
    /// When the witness signed, in seconds since 1970 UTC.
    pub time: u64,
    /// How many records the signed state holds.
    pub count: u64,
    /// The Merkle root of those records.
    pub root: [u8; 32],
    /// The Ed25519 signature.
    pub ed25519: [u8; 64],
    /// The ML-DSA-65 signature.
    pub ml_dsa: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    witness: String,
    time: u64,
    count: u64,
    root: String,
    ed25519: String,
    ml_dsa: String,
}

/// The bytes the ML-DSA signature covers.
fn message(witness: &[u8; 32], salt: &[u8], time: u64, count: u64, root: &[u8; 32]) -> Vec<u8> {
    format!(
        "vathidb|cosign|v2|witness={}|salt={}|time={time}|count={count}|root={}",
        hex::encode(witness),
        hex::encode(salt),
        hex::encode(root)
    )
    .into_bytes()
}

/// The bytes the Ed25519 signature covers: the standard checkpoint cosignature text.
fn standard(salt: &[u8], time: u64, count: u64, root: &[u8; 32]) -> Vec<u8> {
    note::cosigned(time, &note::origin(salt), count, root).into_bytes()
}

/// Seconds since 1970 UTC.
fn now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs())
}

impl Cosignature {
    /// `identity` signs that the database with `salt` held `count` records under `root`.
    pub fn sign(identity: &Identity, salt: &[u8], count: u64, root: &[u8; 32]) -> Self {
        let (witness, time) = (identity.public_key(), now());
        Cosignature {
            witness,
            time,
            count,
            root: *root,
            ed25519: identity.sign(&standard(salt, time, count, root)),
            ml_dsa: identity.sign_pq(&message(&witness, salt, time, count, root), CONTEXT),
        }
    }

    /// True if `key` signed exactly this state of the database with `salt`; both signatures
    /// must hold.
    pub fn verify(&self, key: &PublicSigner, salt: &[u8], count: u64, root: &[u8; 32]) -> bool {
        let msg = message(&key.ed25519, salt, self.time, count, root);
        let std = standard(salt, self.time, count, root);
        self.witness == key.ed25519
            && self.count == count
            && self.root == *root
            && signing::verify(&key.ed25519, &std, &self.ed25519)
            && pq::verify(&key.ml_dsa, &msg, &self.ml_dsa, CONTEXT)
    }

    /// The witness's name in signed notes: `vathidb-witness/` and the start of its key.
    pub fn name(&self) -> String {
        witness_name(&self.witness)
    }

    /// This cosignature as a signed-note line, to append to the database's checkpoint.
    pub fn note_line(&self) -> String {
        let sig = [&self.time.to_be_bytes()[..], &self.ed25519].concat();
        note::line(&self.name(), note::COSIGNATURE, &self.witness, &sig)
    }

    /// One line of JSON, as sent by the witness.
    pub fn encode(&self) -> String {
        let wire = Wire {
            witness: hex::encode(self.witness),
            time: self.time,
            count: self.count,
            root: hex::encode(self.root),
            ed25519: hex::encode(self.ed25519),
            ml_dsa: hex::encode(&self.ml_dsa),
        };
        serde_json::to_string(&wire).unwrap_or_default()
    }

    /// Parse what `encode` wrote.
    pub fn decode(s: &str) -> Result<Self, VathiDbError> {
        let bad = || VathiDbError::Witness("bad cosignature".into());
        let w: Wire = serde_json::from_str(s).map_err(|_| bad())?;
        Ok(Cosignature {
            witness: decode_hex(&w.witness).ok_or_else(bad)?,
            time: w.time,
            count: w.count,
            root: decode_hex(&w.root).ok_or_else(bad)?,
            ed25519: decode_hex(&w.ed25519).ok_or_else(bad)?,
            ml_dsa: decode_hex_vec(&w.ml_dsa).ok_or_else(bad)?,
        })
    }
}

/// The name a witness with this Ed25519 key signs notes under.
pub fn witness_name(key: &[u8; 32]) -> String {
    format!("vathidb-witness/{}", hex::encode(&key[..8]))
}

/// The verifier key standard tools check this witness's cosignatures with.
pub fn witness_vkey(key: &[u8; 32]) -> String {
    note::vkey(&witness_name(key), note::COSIGNATURE, key)
}

/// A witness's public keys as one line: Ed25519 hex, a space, ML-DSA-65 hex.
pub fn encode_key(key: &PublicSigner) -> String {
    format!("{} {}", hex::encode(key.ed25519), hex::encode(&key.ml_dsa))
}

/// Parse what `encode_key` wrote.
pub fn decode_key(s: &str) -> Result<PublicSigner, VathiDbError> {
    let bad = || VathiDbError::Witness("bad witness key".into());
    let (ed, pq) = s.trim().split_once(' ').ok_or_else(bad)?;
    Ok(PublicSigner {
        ed25519: decode_hex(ed).ok_or_else(bad)?,
        ml_dsa: decode_hex_vec(pq)
            .filter(|k| k.len() == pq::PUBLIC_KEY_LEN)
            .ok_or_else(bad)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cosignature_holds_only_for_its_witness_and_state() {
        let (w, other) = (Identity::generate(), Identity::generate());
        let salt = [3u8; 16];
        let c = Cosignature::sign(&w, &salt, 5, &[1; 32]);
        let c = Cosignature::decode(&c.encode()).unwrap();
        assert!(c.verify(&w.public(), &salt, 5, &[1; 32]));
        assert!(!c.verify(&other.public(), &salt, 5, &[1; 32]));
        assert!(!c.verify(&w.public(), &[4; 16], 5, &[1; 32]));
        assert!(!c.verify(&w.public(), &salt, 6, &[1; 32]));
        assert!(!c.verify(&w.public(), &salt, 5, &[2; 32]));
        let key = decode_key(&encode_key(&w.public())).unwrap();
        assert_eq!(key, w.public());
    }
}
