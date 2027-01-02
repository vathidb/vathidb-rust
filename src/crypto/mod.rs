//! Cryptographic building blocks: key derivation, encryption, MACs and randomness.

mod aead;
pub mod compress;
pub(crate) mod hmac;
mod kdf;
mod keyfile;
mod keys;
mod keyservice;
mod layered;
mod mac;
mod member;
pub mod padding;
mod recovery;
mod sealed_record;
mod secret;
mod shamir;
mod shares;
mod strength;

// Building blocks for tests and tools, not a stable part of the API.
#[doc(hidden)]
pub use aead::{decrypt, encrypt};
pub(crate) use hmac::ct_eq;
pub use kdf::KdfParams;
pub use keyfile::KeyFile;
// Building blocks for tests and tools, not a stable part of the API.
pub(crate) use keys::hkdf;
pub use keys::password_key;
#[doc(hidden)]
pub use keys::{Key, Keys};
pub use keyservice::{KeyCommand, KeyService};
pub(crate) use layered::decrypt_as;
#[cfg(test)]
pub(crate) use layered::encrypt_gcm;
pub use layered::{LAYERED, LAYERED_FIPS, LAYERED_SIV};
pub use layered::{decrypt as decrypt_layered, encrypt as encrypt_layered};
pub(crate) use layered::{decrypt_for, encrypt_for, label as cipher_label};
pub use mac::{mac, mac_verify};
pub use member::{MemberKey, MemberPublicKey};
pub use recovery::RecoveryKey;
pub(crate) use sealed_record::encrypt_padded;
pub use shares::RecoveryShare;
pub use strength::{MIN_PASSWORD_LEN, check_password};

/// Length of the per-database Argon2id salt.
pub const SALT_LEN: usize = 16;
/// Length of the per-record AES-GCM nonce.
pub const NONCE_LEN: usize = 12;

/// `N` bytes from the operating system's secure random generator. Panics if the system has
/// none, since every key and nonce depends on it.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the operating system's random generator failed");
    b
}

/// `prefix` then `bytes` in lowercase hex, built in a buffer sized once and wiped on drop, so
/// no copy of a secret's hex is left in freed memory.
pub(crate) fn hex_text(prefix: &str, bytes: &[u8]) -> zeroize::Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = zeroize::Zeroizing::new(String::with_capacity(prefix.len() + 2 * bytes.len()));
    out.push_str(prefix);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}
