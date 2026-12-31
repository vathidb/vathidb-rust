//! Post-quantum keys of trusted signers (ML-DSA, SLH-DSA), and from which record each applies.

use sha2::{Digest, Sha256};

use crate::VathiDbError;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::signing::Level;

/// A trusted signer's extra key; its records with `id >= since` must carry that signature.
#[derive(Debug, Clone)]
pub struct SignerKey {
    pub ed25519: [u8; 32],
    pub key: Vec<u8>,
    pub since: u64,
}

/// An ML-DSA signer key.
pub type PqSigner = SignerKey;

/// The key that applies to a record by `author` with this `id`, if any.
pub fn key_for<'a>(pq: &'a [SignerKey], author: &[u8; 32], id: u64) -> Option<&'a SignerKey> {
    pq.iter()
        .rev()
        .find(|s| &s.ed25519 == author && s.since <= id)
}

/// The newest key `author` has in `keys`.
pub fn newest<'a>(keys: &'a [SignerKey], author: &[u8; 32]) -> Option<&'a SignerKey> {
    keys.iter().rev().find(|s| &s.ed25519 == author)
}

/// Add a signer's key, refusing one that starts earlier than, or is no stronger than, a key the
/// signer already has: a signer's level only goes up.
pub fn push(
    keys: &mut Vec<SignerKey>,
    key: SignerKey,
    level_of: fn(&[u8]) -> Option<Level>,
) -> Result<(), VathiDbError> {
    let weak = || VathiDbError::WeakSigner(hex::encode(key.ed25519));
    let level = level_of(&key.key).ok_or_else(weak)?;
    if let Some(old) = newest(keys, &key.ed25519)
        && (key.since < old.since || level_of(&old.key) >= Some(level))
    {
        return Err(weak());
    }
    keys.push(key);
    Ok(())
}

/// Where `author`'s earliest retirement starts, if it was retired; any retirement counts.
pub fn retired_at(retired: &[SignerKey], author: &[u8; 32]) -> Option<u64> {
    retired
        .iter()
        .filter(|r| &r.ed25519 == author)
        .map(|r| r.since)
        .min()
}

/// A writer starts a signer key at the record count, so a key that starts later was moved.
pub fn starts_late(pq: &[SignerKey], slh: &[SignerKey], records: usize) -> bool {
    pq.iter().chain(slh).any(|k| k.since > records as u64)
}

/// Whether `key` must be added for `author`: not if it is already its newest key; yes if it
/// has none or `key` is stronger; an error if it differs and is no stronger.
pub fn needs(
    keys: &[SignerKey],
    author: &[u8; 32],
    key: &[u8],
    level_of: fn(&[u8]) -> Option<Level>,
) -> Result<bool, VathiDbError> {
    match newest(keys, author) {
        None => Ok(true),
        Some(old) if old.key == key => Ok(false),
        Some(old) if level_of(key) > level_of(&old.key) => Ok(true),
        Some(_) => Err(VathiDbError::InvalidKey(format!(
            "signer {} already has a different key at the same or a higher level; a level \
             only goes up",
            hex::encode(author)
        ))),
    }
}

/// True if `author` already has a key in `pq`.
pub fn has_key(pq: &[SignerKey], author: &[u8; 32]) -> bool {
    pq.iter().any(|s| &s.ed25519 == author)
}

/// Canonical text for the header tag: each signer's ID, a hash of its key, and `since`.
pub fn label(pq: &[SignerKey]) -> String {
    pq.iter()
        .map(|s| {
            let digest = hex::encode(Sha256::digest(&s.key));
            format!("{}:{digest}:{}", hex::encode(s.ed25519), s.since)
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub fn key32(hex: &str) -> Result<[u8; 32], VathiDbError> {
    decode_hex::<32>(hex).ok_or(VathiDbError::Authentication)
}

/// A retired signer, kept in the same shape as signer keys; `since` is where it stops.
pub fn retired_key(public_key: &str, until: u64) -> Result<SignerKey, VathiDbError> {
    Ok(SignerKey {
        ed25519: key32(public_key)?,
        key: Vec::new(),
        since: until,
    })
}

/// A signer key read from the log.
pub fn signer_key(public_key: &str, key: &str, since: u64) -> Result<SignerKey, VathiDbError> {
    let key = decode_hex_vec(key).ok_or(VathiDbError::Authentication)?;
    Ok(SignerKey {
        ed25519: key32(public_key)?,
        key,
        since,
    })
}
