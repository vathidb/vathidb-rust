//! Pads and encrypts a record in one buffer, so a large record is not copied once per layer.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm_siv::Aes256GcmSiv;
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use super::layered::{INFO_INNER, INFO_INNER_SIV, INFO_OUTER, INFO_OUTER_FIPS};
use super::padding::padded_len;
use super::{Key, NONCE_LEN, random_bytes};
use crate::VathiDbError;

/// Length of each layer's tag.
const TAG_LEN: usize = 16;
/// Length of the XChaCha20-Poly1305 nonce.
const XNONCE_LEN: usize = 24;

/// `encrypt_for(fips, key, &pad(data), aad)`, built in place: the same bytes, one buffer.
pub fn encrypt_padded(
    fips: bool,
    key: &Key,
    data: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VathiDbError> {
    let outer_nonce = if fips { NONCE_LEN } else { XNONCE_LEN };
    let head = outer_nonce + NONCE_LEN;
    let size = padded_len(data.len());
    let mut buf = Zeroizing::new(Vec::with_capacity(head + size + 2 * TAG_LEN));
    buf.resize(head, 0);
    buf.extend_from_slice(data);
    buf.push(0x80);
    buf.resize(head + size, 0);
    match fips {
        true => seal::<Aes256Gcm>(&key.subkey(INFO_INNER)?, aad, &mut buf, outer_nonce)?,
        false => seal::<Aes256GcmSiv>(&key.subkey(INFO_INNER_SIV)?, aad, &mut buf, outer_nonce)?,
    }
    match fips {
        true => seal::<Aes256Gcm>(&key.subkey(INFO_OUTER_FIPS)?, aad, &mut buf, 0)?,
        false => seal::<XChaCha20Poly1305>(&key.subkey(INFO_OUTER)?, aad, &mut buf, 0)?,
    }
    // Only ciphertext is left, so the buffer needs no wiping from here on.
    Ok(std::mem::take(&mut *buf))
}

/// Encrypt `buf[at + nonce..]` in place, write the fresh nonce at `at` and append the tag.
fn seal<C: AeadInOut + KeyInit>(
    key: &Key,
    aad: &[u8],
    buf: &mut Zeroizing<Vec<u8>>,
    at: usize,
) -> Result<(), VathiDbError> {
    let len = std::mem::size_of::<Nonce<C>>();
    let fresh = random_bytes::<XNONCE_LEN>();
    let nonce = Nonce::<C>::try_from(&fresh[..len]).map_err(|_| VathiDbError::Encrypt)?;
    let cipher = C::new_from_slice(&key.0).map_err(|_| VathiDbError::Encrypt)?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, (&mut buf[at + len..]).into())
        .map_err(|_| VathiDbError::Encrypt)?;
    buf[at..at + len].copy_from_slice(&nonce);
    buf.extend_from_slice(&tag);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::layered::decrypt_for;
    use crate::crypto::padding::{pad, unpad};

    #[test]
    fn the_one_buffer_record_opens_like_the_layered_one() {
        let key = Key(random_bytes::<32>());
        for fips in [false, true] {
            for data in [&b""[..], b"from Pooja", &[0x80; 70_000]] {
                let ct = encrypt_padded(fips, &key, data, b"record 1").unwrap();
                assert_eq!(
                    ct.len(),
                    crate::crypto::encrypt_for(fips, &key, &pad(data), b"record 1")
                        .unwrap()
                        .len()
                );
                let plain = decrypt_for(fips, &key, &ct, b"record 1").unwrap();
                assert_eq!(&*unpad(plain).unwrap(), data);
                assert!(decrypt_for(fips, &key, &ct, b"record 2").is_err());
                assert!(decrypt_for(!fips, &key, &ct, b"record 1").is_err());
            }
        }
    }
}
