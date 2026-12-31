//! HMAC-SHA256 (RFC 2104, FIPS 198-1) and HKDF-SHA256 (RFC 5869), built on SHA-256.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::VathiDbError;

/// SHA-256 block size in bytes.
const BLOCK: usize = 64;
/// SHA-256 output size in bytes.
pub(crate) const HASH_LEN: usize = 32;
/// Longest HKDF output RFC 5869 allows: 255 blocks.
const MAX_OKM: usize = 255 * HASH_LEN;

/// HMAC-SHA256 tag of `msg` under `key`; keys longer than a block are hashed first.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; HASH_LEN] {
    hmac_parts(key, &[msg])
}

/// HMAC-SHA256 over the concatenation of `parts`, without copying them together.
fn hmac_parts(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut k = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        hash_into(Sha256::new_with_prefix(key), &mut k[..HASH_LEN]);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new_with_prefix(&pad(&k, 0x36)[..]);
    parts.iter().for_each(|p| inner.update(p));
    let mut ih = Zeroizing::new([0u8; HASH_LEN]);
    hash_into(inner, &mut ih[..]);
    let mut tag = [0u8; HASH_LEN];
    hash_into(
        Sha256::new_with_prefix(&pad(&k, 0x5c)[..]).chain_update(&ih[..]),
        &mut tag,
    );
    tag
}

/// The key block XORed with `byte`, wiped when dropped.
fn pad(k: &[u8; BLOCK], byte: u8) -> Zeroizing<[u8; BLOCK]> {
    Zeroizing::new(k.map(|b| b ^ byte))
}

/// Finish `h` straight into `out`, so no copy of the digest is left behind.
fn hash_into(h: Sha256, out: &mut [u8]) {
    h.finalize_into(out.try_into().expect("a 32-byte output"));
}

/// Byte equality whose running time depends only on the lengths, never the contents.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && std::hint::black_box(diff) == 0
}

/// HKDF-Extract: a pseudorandom key from `ikm`; a missing salt means 32 zero bytes.
pub(crate) fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> Zeroizing<[u8; HASH_LEN]> {
    Zeroizing::new(hmac_sha256(salt.unwrap_or(&[0u8; HASH_LEN]), ikm))
}

/// HKDF-Expand: fill `out` from `prk` and `info`; at most 255 * 32 bytes.
pub(crate) fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), VathiDbError> {
    if out.len() > MAX_OKM {
        return Err(VathiDbError::KeyDerivation);
    }
    let mut t = Zeroizing::new([0u8; HASH_LEN]);
    for (i, chunk) in out.chunks_mut(HASH_LEN).enumerate() {
        let prev: &[u8] = if i == 0 { &[] } else { &t[..] };
        let counter = [i as u8 + 1];
        *t = hmac_parts(prk, &[prev, info, &counter]);
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    Ok(())
}

/// PBKDF2-HMAC-SHA256 (RFC 8018, NIST SP 800-132) for one 32-byte block.
pub(crate) fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
) -> Zeroizing<[u8; HASH_LEN]> {
    let first = Zeroizing::new([salt, &1u32.to_be_bytes()].concat());
    let mut u = Zeroizing::new(hmac_sha256(password, &first));
    let mut out = Zeroizing::new(*u);
    for _ in 1..rounds {
        *u = hmac_sha256(password, &*u);
        out.iter_mut().zip(u.iter()).for_each(|(o, b)| *o ^= b);
    }
    out
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod kani_proofs {
    /// The constant-time comparison agrees with plain equality on every pair of inputs.
    #[kani::proof]
    #[kani::unwind(6)]
    fn constant_time_equality_is_equality() {
        let (a, b): ([u8; 4], [u8; 4]) = (kani::any(), kani::any());
        let n: usize = kani::any_where(|&n: &usize| n <= 4);
        assert_eq!(super::ct_eq(&a, &b[..n]), a[..] == b[..n]);
    }
}
