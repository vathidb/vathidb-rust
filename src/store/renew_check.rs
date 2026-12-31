//! Renewals checked without the password, for backups and watchers: each root must match the
//! records, the Ed25519 signature must be by a signer of the file, and the SLH-DSA signature
//! must verify. Only `verify` (with the password) also ties the SLH-DSA key to the owner's seed.

use super::renew::{CONTEXT, Renewal, message};
use crate::VathiDbError;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::merkle;
use crate::signing::{self, Level, slh};

/// How many renewals `text` holds, refusing any that is damaged or does not fit the records.
pub fn check_renewals(
    text: &[u8],
    salt: &[u8],
    hashes: &[[u8; 32]],
    signers: &[[u8; 32]],
) -> Result<usize, VathiDbError> {
    let text = std::str::from_utf8(text).map_err(|_| VathiDbError::Renewal)?;
    let leaves: Vec<[u8; 32]> = hashes.iter().map(merkle::leaf).collect();
    let mut last = 0;
    let mut n = 0;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let r: Renewal = serde_json::from_str(line).map_err(|_| VathiDbError::Renewal)?;
        if r.count < last || !fits(&r, salt, &leaves, signers) {
            return Err(VathiDbError::Renewal);
        }
        (last, n) = (r.count, n + 1);
    }
    Ok(n)
}

fn fits(r: &Renewal, salt: &[u8], leaves: &[[u8; 32]], signers: &[[u8; 32]]) -> bool {
    let Some(covered) = leaves.get(..r.count as usize) else {
        return false;
    };
    let msg = message(salt, r.count, &r.root, r.time, &r.slh_key);
    let signed = decode_hex::<64>(&r.ed25519)
        .is_some_and(|sig| signers.iter().any(|k| signing::verify(k, &msg, &sig)));
    let slh_ok = decode_hex_vec(&r.slh_key)
        .zip(decode_hex_vec(&r.slh))
        .is_some_and(|(k, s)| {
            k.len() == slh::public_key_len(Level::High) && slh::verify(&k, &msg, &s, CONTEXT)
        });
    hex::encode(merkle::root(covered)) == r.root && signed && slh_ok
}
