//! The keys that encrypt key slots, and what each slot's encryption is bound to.

use zeroize::Zeroizing;

use super::slots::{Secret, SlotKind};
use crate::crypto::{self, KdfParams, Key, SALT_LEN};
use crate::{Labels, VathiDbError};

/// The key that encrypts a slot: Argon2id of the password, HKDF of the recovery key, or HKDF
/// of the secret a member key recovers from the slot's ML-KEM ciphertext.
pub(super) fn slot_key(
    secret: &Secret<'_>,
    salt: &[u8; SALT_LEN],
    kdf: Option<&KdfParams>,
    kem: Option<&[u8]>,
    labels: Labels,
) -> Result<Key, VathiDbError> {
    Ok(slot_keys(secret, salt, kdf, kem, labels)?.remove(0))
}

/// The keys a slot may be encrypted with: the one `slot_key` makes, and for a password and key
/// file slot in an older file also the one formats 5 and 6 made, named `vathidb` there.
pub(super) fn slot_keys(
    secret: &Secret<'_>,
    salt: &[u8; SALT_LEN],
    kdf: Option<&KdfParams>,
    kem: Option<&[u8]>,
    labels: Labels,
) -> Result<Vec<Key>, VathiDbError> {
    if let (Secret::Member(m), None, Some(ct)) = (secret, kdf, kem) {
        return Ok(vec![member_key(&*m.open(ct)?, salt, labels)?]);
    }
    match (secret, kdf) {
        (Secret::Password(p), Some(kdf)) => Ok(vec![Key(*crypto::password_key(p, salt, kdf)?)]),
        (Secret::PasswordAndKeyFile(p, file), Some(kdf)) => {
            // Both are needed: the key comes from the stretched password and the file together.
            let mut ikm = Zeroizing::new([0u8; 64]);
            ikm[..32].copy_from_slice(&*crypto::password_key(p, salt, kdf)?);
            ikm[32..].copy_from_slice(file.bytes());
            let mut names = vec![labels];
            if labels == Labels::Legacy {
                names.push(Labels::Current);
            }
            let key = |l: Labels| {
                let info = l.label("v1 password and key file slot");
                Ok(Key(*crypto::hkdf(Some(salt), ikm.as_slice(), &info)?))
            };
            names.into_iter().map(key).collect()
        }
        (Secret::Recovery(r), None) => Ok(vec![Key(*crypto::hkdf(
            Some(salt),
            r.bytes(),
            &labels.label("v1 recovery slot"),
        )?)]),
        _ => Err(VathiDbError::InvalidKdf(
            "key slot settings do not match its kind".into(),
        )),
    }
}

pub(super) fn member_key(
    shared: &[u8; 32],
    salt: &[u8; SALT_LEN],
    labels: Labels,
) -> Result<Key, VathiDbError> {
    let info = labels.label("v1 member slot");
    Ok(Key(*crypto::hkdf(Some(salt), shared, &info)?))
}

/// Binds a slot to its database, kind, salt and settings: changing any of them breaks it.
pub(super) fn aad(
    labels: Labels,
    db: &[u8],
    kind: SlotKind,
    salt: &[u8],
    kdf: Option<&KdfParams>,
    cipher: Option<&str>,
    kem: Option<&str>,
) -> Vec<u8> {
    let kdf = kdf.map(KdfParams::label).unwrap_or_default();
    let cipher = cipher.map(|c| format!("|cipher={c}")).unwrap_or_default();
    let kem = kem.map(|k| format!("|kem={k}")).unwrap_or_default();
    format!(
        "{} key slot v1|db={}|kind={kind:?}|salt={}|kdf={kdf}{cipher}{kem}",
        labels.name(),
        hex::encode(db),
        hex::encode(salt)
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyFile;

    #[test]
    fn an_older_key_file_slot_is_tried_with_both_names() {
        let file = KeyFile::generate();
        let secret = Secret::PasswordAndKeyFile(b"Pooja Gosika", &file);
        let (salt, kdf) = ([3u8; SALT_LEN], KdfParams::MINIMUM);
        let keys = |l| slot_keys(&secret, &salt, Some(&kdf), None, l).unwrap();
        let (older, newer) = (keys(Labels::Legacy), keys(Labels::Current));
        assert_eq!(older.len(), 2);
        assert_eq!(newer.len(), 1);
        assert_eq!(
            older[1].0, newer[0].0,
            "formats 5 and 6 used the vathidb name"
        );
        assert_ne!(older[0].0, older[1].0);
    }
}
