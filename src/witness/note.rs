//! Checkpoints and cosignatures in the open transparency-log formats (C2SP signed-note,
//! tlog-checkpoint and tlog-cosignature v1), so standard log tooling can read and check them.

use sha2::{Digest, Sha256};

use crate::VathiDbError;
use crate::encoding::base64;
use crate::signing;

/// Signature type of an Ed25519 note signature, used by the database itself.
pub const ED25519: u8 = 0x01;
/// Signature type of a timestamped Ed25519 checkpoint cosignature, used by witnesses.
pub const COSIGNATURE: u8 = 0x04;

/// The log origin of the database with `salt`.
pub fn origin(salt: &[u8]) -> String {
    format!("vathidb/{}", hex::encode(salt))
}

/// Checkpoint text: origin, tree size and base64 Merkle root, one per line.
pub fn checkpoint(origin: &str, count: u64, root: &[u8; 32]) -> String {
    format!("{origin}\n{count}\n{}\n", base64::encode(root))
}

/// What a witness signs: the domain line, its time in seconds, then the checkpoint.
pub fn cosigned(time: u64, origin: &str, count: u64, root: &[u8; 32]) -> String {
    format!(
        "cosignature/v1\ntime {time}\n{}",
        checkpoint(origin, count, root)
    )
}

/// The 4-byte key ID: SHA-256 of the name, a newline, the signature type and the key.
pub fn key_id(name: &str, kind: u8, key: &[u8; 32]) -> [u8; 4] {
    let h = Sha256::new()
        .chain_update(name)
        .chain_update([b'\n', kind])
        .chain_update(key)
        .finalize();
    [h[0], h[1], h[2], h[3]]
}

/// A verifier key: `name+<key ID hex>+base64(type ‖ key)`.
pub fn vkey(name: &str, kind: u8, key: &[u8; 32]) -> String {
    let id = hex::encode(key_id(name, kind, key));
    format!(
        "{name}+{id}+{}",
        base64::encode(&[&[kind][..], key].concat())
    )
}

/// One signature line: em dash, the name, then base64 of key ID ‖ signature bytes.
pub fn line(name: &str, kind: u8, key: &[u8; 32], sig: &[u8]) -> String {
    let body = [&key_id(name, kind, key)[..], sig].concat();
    format!("\u{2014} {name} {}\n", base64::encode(&body))
}

/// A known key a note's signatures are checked against.
pub struct Known {
    /// The key name signatures carry.
    pub name: String,
    /// The signature type: `ED25519` or `COSIGNATURE`.
    pub kind: u8,
    /// The Ed25519 public key.
    pub key: [u8; 32],
}

impl Known {
    /// Parse a verifier key written by `vkey`.
    pub fn parse(vkey: &str) -> Result<Self, VathiDbError> {
        let bad = || VathiDbError::Witness("bad verifier key".into());
        // Names and IDs hold no `+`, but base64 can: split at the first two only.
        let mut parts = vkey.trim().splitn(3, '+');
        let (Some(name), Some(id), Some(body)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        let body = base64::decode(body)
            .filter(|b| b.len() == 33)
            .ok_or_else(bad)?;
        let known = Known {
            name: name.to_owned(),
            kind: body[0],
            key: body[1..].try_into().map_err(|_| bad())?,
        };
        let ok = !name.is_empty() && id == hex::encode(known.id());
        ok.then_some(known).ok_or_else(bad)
    }

    fn id(&self) -> [u8; 4] {
        key_id(&self.name, self.kind, &self.key)
    }
}

/// The checkpoint text of a signed note, once at least one known key's signature verifies and
/// none fails. Signatures from unknown keys are ignored.
pub fn verify(note: &str, known: &[Known]) -> Result<String, VathiDbError> {
    let bad = |why: &str| VathiDbError::Witness(why.into());
    let split = note.rfind("\n\n").ok_or_else(|| bad("not a signed note"))?;
    let (text, sigs) = (&note[..split + 1], &note[split + 2..]);
    let mut good = 0;
    for l in sigs.lines() {
        let rest = l
            .strip_prefix("\u{2014} ")
            .ok_or_else(|| bad("bad signature line"))?;
        let (name, b64) = rest
            .split_once(' ')
            .ok_or_else(|| bad("bad signature line"))?;
        let raw = base64::decode(b64)
            .filter(|r| r.len() > 4)
            .ok_or_else(|| bad("bad base64"))?;
        let Some(k) = known.iter().find(|k| k.name == name && raw[..4] == k.id()) else {
            continue;
        };
        if !check(k, text, &raw[4..]) {
            return Err(bad("a known key's signature does not verify"));
        }
        good += 1;
    }
    (good > 0)
        .then(|| text.to_owned())
        .ok_or_else(|| bad("no known key signed the note"))
}

/// One known key's signature over the note text, by its signature type.
fn check(k: &Known, text: &str, sig: &[u8]) -> bool {
    let ed = |msg: &[u8], s: &[u8]| {
        <[u8; 64]>::try_from(s).is_ok_and(|s| signing::verify(&k.key, msg, &s))
    };
    match (k.kind, sig.len()) {
        (ED25519, 64) => ed(text.as_bytes(), sig),
        (COSIGNATURE, 72) => {
            let time = u64::from_be_bytes(sig[..8].try_into().unwrap_or_default());
            ed(
                format!("cosignature/v1\ntime {time}\n{text}").as_bytes(),
                &sig[8..],
            )
        }
        _ => false,
    }
}
