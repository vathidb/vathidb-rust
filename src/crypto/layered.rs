//! AES-256-GCM-SIV (AES-256-GCM on older data) inside XChaCha20-Poly1305 with independent keys:
//! both must break to read data, and a repeated inner nonce reveals no more than equal plaintexts.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::{Key, aead, random_bytes};
use crate::VathiDbError;

/// Label for the two-layer scheme with AES-256-GCM inside, written before AES-256-GCM-SIV.
pub const LAYERED: &str = "aes-256-gcm+xchacha20-poly1305";
/// Label for the two-layer scheme with AES-256-GCM-SIV inside, used for all new data.
pub const LAYERED_SIV: &str = "aes-256-gcm-siv+xchacha20-poly1305";

/// Label for the FIPS profile: AES-256-GCM inside AES-256-GCM, with independent keys and nonces.
pub const LAYERED_FIPS: &str = "aes-256-gcm+aes-256-gcm";

pub(super) const INFO_INNER: &[u8] = b"vathidb v1 layer aes-256-gcm";
pub(super) const INFO_OUTER_FIPS: &[u8] = b"vathidb v1 fips outer layer aes-256-gcm";
pub(super) const INFO_INNER_SIV: &[u8] = b"vathidb v1 layer aes-256-gcm-siv";
pub(super) const INFO_OUTER: &[u8] = b"vathidb v1 layer xchacha20-poly1305";
const XNONCE_LEN: usize = 24;

/// Returns `xnonce || XChaCha20-Poly1305(AES-256-GCM-SIV(plaintext))`, labelled `LAYERED_SIV`;
/// both layers bind `aad`.
pub fn encrypt(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VathiDbError> {
    let inner = aead::encrypt_siv(&key.subkey(INFO_INNER_SIV)?, plaintext, aad)?;
    wrap(key, &inner, aad)
}

/// The older `LAYERED` scheme, with AES-256-GCM inside; only tests still write it.
#[cfg(test)]
pub fn encrypt_gcm(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VathiDbError> {
    let inner = aead::encrypt(&key.subkey(INFO_INNER)?, plaintext, aad)?;
    wrap(key, &inner, aad)
}

fn wrap(key: &Key, inner: &[u8], aad: &[u8]) -> Result<Vec<u8>, VathiDbError> {
    let nonce = random_bytes::<XNONCE_LEN>();
    let payload = Payload { msg: inner, aad };
    let ct = outer(key)?
        .encrypt(
            &XNonce::try_from(nonce.as_ref()).map_err(|_| VathiDbError::Encrypt)?,
            payload,
        )
        .map_err(|_| VathiDbError::Encrypt)?;
    Ok([nonce.to_vec(), ct].concat())
}

/// Remove both layers of `LAYERED_SIV` data; any change or a different `aad` fails.
pub fn decrypt(key: &Key, data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    aead::decrypt_siv(&key.subkey(INFO_INNER_SIV)?, &unwrap(key, data, aad)?, aad)
}

fn unwrap(key: &Key, data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    if data.len() < XNONCE_LEN {
        return Err(VathiDbError::Decrypt);
    }
    let (nonce, ct) = data.split_at(XNONCE_LEN);
    outer(key)?
        .decrypt(
            &XNonce::try_from(nonce).map_err(|_| VathiDbError::Decrypt)?,
            Payload { msg: ct, aad },
        )
        .map(Zeroizing::new)
        .map_err(|_| VathiDbError::Decrypt)
}

/// The two-layer label a database with this profile writes.
pub fn label(fips: bool) -> &'static str {
    if fips { LAYERED_FIPS } else { LAYERED_SIV }
}

/// Encrypt with the profile's two layers: `encrypt`, or AES-256-GCM twice for FIPS.
pub fn encrypt_for(
    fips: bool,
    key: &Key,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VathiDbError> {
    if !fips {
        return encrypt(key, plaintext, aad);
    }
    let inner = aead::encrypt(&key.subkey(INFO_INNER)?, plaintext, aad)?;
    aead::encrypt(&key.subkey(INFO_OUTER_FIPS)?, &inner, aad)
}

/// Undo `encrypt_for` with the same profile.
pub fn decrypt_for(
    fips: bool,
    key: &Key,
    data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    decrypt_as(Some(label(fips)), key, data, aad)
}

/// Decrypt by label: two layers with either inner cipher, or AES-256-GCM alone for older data.
pub fn decrypt_as(
    cipher: Option<&str>,
    key: &Key,
    data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    match cipher {
        None => aead::decrypt(key, data, aad),
        Some(LAYERED) => aead::decrypt(&key.subkey(INFO_INNER)?, &unwrap(key, data, aad)?, aad),
        Some(LAYERED_SIV) => decrypt(key, data, aad),
        Some(LAYERED_FIPS) => {
            let inner = aead::decrypt(&key.subkey(INFO_OUTER_FIPS)?, data, aad)?;
            aead::decrypt(&key.subkey(INFO_INNER)?, &inner, aad)
        }
        Some(_) => Err(VathiDbError::Decrypt),
    }
}

fn outer(key: &Key) -> Result<XChaCha20Poly1305, VathiDbError> {
    XChaCha20Poly1305::new_from_slice(&key.subkey(INFO_OUTER)?.0).map_err(|_| VathiDbError::Encrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Key = Key([3; 32]);

    #[test]
    fn roundtrip_and_any_change_fails() {
        let ct = encrypt(&KEY, b"from Pooja", b"record 1").unwrap();
        assert_eq!(*decrypt(&KEY, &ct, b"record 1").unwrap(), b"from Pooja");
        assert!(decrypt(&Key([4; 32]), &ct, b"record 1").is_err());
        assert!(decrypt(&KEY, &ct, b"record 2").is_err());
        let mut flipped = ct.clone();
        flipped[30] ^= 1;
        assert!(decrypt(&KEY, &flipped, b"record 1").is_err());
        assert!(decrypt(&KEY, &ct[..20], b"record 1").is_err());
    }

    #[test]
    fn each_layer_alone_is_not_enough() {
        let ct = encrypt(&KEY, b"secret", b"").unwrap();
        assert!(aead::decrypt_siv(&KEY.subkey(INFO_INNER_SIV).unwrap(), &ct, b"").is_err());
        assert!(aead::decrypt(&KEY, &ct, b"").is_err());
    }

    #[test]
    fn the_label_picks_the_scheme() {
        let old = aead::encrypt(&KEY, b"old", b"").unwrap();
        assert_eq!(*decrypt_as(None, &KEY, &old, b"").unwrap(), b"old");
        let gcm = encrypt_gcm(&KEY, b"gcm", b"").unwrap();
        assert_eq!(*decrypt_as(Some(LAYERED), &KEY, &gcm, b"").unwrap(), b"gcm");
        let new = encrypt(&KEY, b"new", b"").unwrap();
        assert_eq!(
            *decrypt_as(Some(LAYERED_SIV), &KEY, &new, b"").unwrap(),
            b"new"
        );
        assert!(decrypt_as(Some(LAYERED), &KEY, &new, b"").is_err());
        assert!(decrypt_as(Some(LAYERED_SIV), &KEY, &gcm, b"").is_err());
        assert!(decrypt_as(Some("rot13"), &KEY, &new, b"").is_err());
        assert!(decrypt_as(None, &KEY, &new, b"").is_err());
    }
}
