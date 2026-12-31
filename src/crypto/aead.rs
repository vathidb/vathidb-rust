//! AES-256-GCM and AES-256-GCM-SIV: encryption that also detects any change to the ciphertext.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use aes_gcm_siv::Aes256GcmSiv;

use zeroize::Zeroizing;

use super::{Key, NONCE_LEN, random_bytes};
use crate::VathiDbError;

/// Encrypt with a fresh random nonce; returns `nonce || ciphertext+tag`.
/// `aad` is authenticated but not encrypted: decryption fails unless the same `aad` is given.
pub fn encrypt(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VathiDbError> {
    seal::<Aes256Gcm>(key, plaintext, aad)
}

/// `encrypt` with AES-256-GCM-SIV.
pub fn encrypt_siv(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VathiDbError> {
    seal::<Aes256GcmSiv>(key, plaintext, aad)
}

/// `decrypt` with AES-256-GCM-SIV.
pub fn decrypt_siv(key: &Key, data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    open::<Aes256GcmSiv>(key, data, aad)
}

fn seal<C: Aead + KeyInit>(
    key: &Key,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VathiDbError> {
    let nonce = random_bytes::<NONCE_LEN>();
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let ct = cipher::<C>(key)?
        .encrypt(
            &Nonce::try_from(nonce.as_ref()).map_err(|_| VathiDbError::Encrypt)?,
            payload,
        )
        .map_err(|_| VathiDbError::Encrypt)?;
    Ok([nonce.to_vec(), ct].concat())
}

/// Decrypt `nonce || ciphertext+tag` with the `aad` it was encrypted with; the plaintext is
/// wiped from memory when dropped.
pub fn decrypt(key: &Key, data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    open::<Aes256Gcm>(key, data, aad)
}

fn open<C: Aead + KeyInit>(
    key: &Key,
    data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    if data.len() < NONCE_LEN {
        return Err(VathiDbError::Decrypt);
    }
    let (nonce, ct) = data.split_at(NONCE_LEN);
    cipher::<C>(key)?
        .decrypt(
            &Nonce::try_from(nonce).map_err(|_| VathiDbError::Decrypt)?,
            Payload { msg: ct, aad },
        )
        .map(Zeroizing::new)
        .map_err(|_| VathiDbError::Decrypt)
}

fn cipher<C: KeyInit>(key: &Key) -> Result<C, VathiDbError> {
    C::new_from_slice(&key.0).map_err(|_| VathiDbError::Encrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_wrong_key_and_wrong_aad() {
        let ct = encrypt(&Key([1; 32]), b"secret", b"record 1").unwrap();
        assert_eq!(
            *decrypt(&Key([1; 32]), &ct, b"record 1").unwrap(),
            b"secret"
        );
        assert!(decrypt(&Key([2; 32]), &ct, b"record 1").is_err());
        assert!(decrypt(&Key([1; 32]), &ct, b"record 2").is_err());
        assert!(decrypt(&Key([1; 32]), &ct, b"").is_err());
    }
}
