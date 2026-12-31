//! HMAC-SHA256: a fingerprint only the holder of the secret key can produce.

use super::hmac::{ct_eq, hmac_sha256};
use crate::VathiDbError;

/// Compute the HMAC-SHA256 tag of `data`.
pub fn mac(key: &[u8; 32], data: &[u8]) -> Result<[u8; 32], VathiDbError> {
    Ok(hmac_sha256(key, data))
}

/// Check a tag in constant time, so timing reveals nothing about the correct tag.
pub fn mac_verify(key: &[u8; 32], data: &[u8], tag: &[u8]) -> Result<(), VathiDbError> {
    if ct_eq(&hmac_sha256(key, data), tag) {
        Ok(())
    } else {
        Err(VathiDbError::Authentication)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_changed_data_and_wrong_key() {
        let tag = mac(&[7; 32], b"Pooja").unwrap();
        assert!(mac_verify(&[7; 32], b"Pooja", &tag).is_ok());
        assert!(mac_verify(&[7; 32], b"Pooja Gosika", &tag).is_err());
        assert!(mac_verify(&[8; 32], b"Pooja", &tag).is_err());
        assert!(mac_verify(&[7; 32], b"Pooja", &tag[..31]).is_err());
    }
}
