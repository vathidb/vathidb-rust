//! Root secret to keys: HKDF splits the database's root secret into one key per job.
//! Argon2id turns a password into a key, for key slots and for files from before key slots.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::KdfParams;
use super::hmac::{hkdf_expand, hkdf_extract};
use crate::{Labels, VathiDbError};

/// A 256-bit AES key, wiped from memory when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Key(pub(crate) [u8; 32]);

impl Key {
    /// A key from raw bytes, for benchmarks and tests; database keys come from `Keys`.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Key(bytes)
    }

    /// An independent key for one purpose, derived from this one with HKDF; `info` names it.
    pub fn subkey(&self, info: &[u8]) -> Result<Key, VathiDbError> {
        Ok(Key(expand(&self.0, info)?))
    }
}

/// Every key a database needs, all derived from its root secret and wiped when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Keys {
    /// The root secret: random for new databases, the Argon2id hash of the password for files
    /// from before key slots (format versions 1 to 4). Key slots hold it, encrypted.
    pub(crate) root: [u8; 32],
    /// Encrypts record contents.
    pub(crate) enc: Key,
    /// Authenticates the file header.
    pub(crate) mac: [u8; 32],
    /// Seed for the password holder's signing identity.
    pub(crate) owner_seed: [u8; 32],
    /// Authenticates the rollback anchor kept outside the database file.
    pub(crate) anchor_mac: [u8; 32],
    /// The name every key and signature of this database is bound to.
    #[zeroize(skip)]
    pub(crate) labels: Labels,
}

impl Keys {
    /// Format versions 1 to 4: the root secret is the Argon2id hash of the password.
    pub fn derive(password: &[u8], salt: &[u8], kdf: &KdfParams) -> Result<Self, VathiDbError> {
        Self::from_root(&*password_key(password, salt, kdf)?, salt, Labels::Legacy)
    }

    /// Derive every key from the root secret and the database's salt.
    pub fn from_root(root: &[u8; 32], salt: &[u8], labels: Labels) -> Result<Self, VathiDbError> {
        let prk = hkdf_extract(Some(salt), root);
        let key = |purpose: &str| expand(&prk, &labels.label(purpose));
        Ok(Keys {
            root: *root,
            enc: Key(key("v1 encryption")?),
            mac: key("v1 header mac")?,
            owner_seed: key("v1 owner signing key")?,
            anchor_mac: key("v1 anchor mac")?,
            labels,
        })
    }

    /// The key that encrypts one record, named by the record's associated data.
    pub fn record_key(&self, aad: &[u8]) -> Result<Key, VathiDbError> {
        self.enc.subkey(aad)
    }
}

/// Slow, memory-hard password hashing so each guess is expensive.
pub(crate) fn password_key(
    password: &[u8],
    salt: &[u8],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VathiDbError> {
    if kdf.is_fips() {
        kdf.validate()?;
        return Ok(super::hmac::pbkdf2_sha256(password, salt, kdf.iterations));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    kdf.argon2()?
        .hash_password_into(password, salt, out.as_mut_slice())
        .map_err(|_| VathiDbError::KeyDerivation)?;
    Ok(out)
}

/// HKDF-SHA256: one 32-byte key for the purpose named by `info`.
pub(crate) fn hkdf(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, VathiDbError> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_expand(&*hkdf_extract(salt, ikm), info, out.as_mut_slice())?;
    Ok(out)
}

/// One independent 32-byte key for the purpose named by `info`.
fn expand(prk: &[u8; 32], info: &[u8]) -> Result<[u8; 32], VathiDbError> {
    let mut out = [0u8; 32];
    hkdf_expand(prk, info, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SALT_LEN, random_bytes};

    #[test]
    fn keys_are_independent_and_repeatable() {
        let salt = random_bytes::<SALT_LEN>();
        let kdf = KdfParams::MINIMUM;
        let a = Keys::derive(b"pw", &salt, &kdf).unwrap();
        let b = Keys::derive(b"pw", &salt, &kdf).unwrap();
        assert_eq!(a.mac, b.mac);
        assert_ne!(a.enc.0, a.mac);
        assert_ne!(a.mac, a.owner_seed);
        assert_ne!(a.mac, a.anchor_mac);
    }

    #[test]
    fn subkeys_differ_by_purpose_and_from_the_parent() {
        let k = Key([5; 32]);
        let (a, b) = (
            k.subkey(b"record 0").unwrap(),
            k.subkey(b"record 1").unwrap(),
        );
        assert_ne!(a.0, b.0);
        assert_ne!(a.0, k.0);
        assert_eq!(a.0, k.subkey(b"record 0").unwrap().0);
    }

    #[test]
    fn different_settings_give_different_keys() {
        let salt = random_bytes::<SALT_LEN>();
        let slow = KdfParams {
            iterations: 3,
            ..KdfParams::MINIMUM
        };
        let a = Keys::derive(b"pw", &salt, &KdfParams::MINIMUM).unwrap();
        let b = Keys::derive(b"pw", &salt, &slow).unwrap();
        assert_ne!(a.mac, b.mac);
    }
}
