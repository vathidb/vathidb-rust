//! Member keys: ML-KEM-1024 (FIPS 203) lets the owner give another person their own way in.
//! The person keeps the member key; the owner only ever sees its public half.

use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Key, KeyExport,
    MlKem1024, Seed,
};
use std::path::Path;

use zeroize::Zeroizing;

use super::keyfile::{read_small, write_private};

use crate::VathiDbError;
use crate::encoding::{decode_hex_vec, is_lower_hex};

const SECRET_PREFIX: &str = "vathidb-member-key-";
const PUBLIC_PREFIX: &str = "vathidb-member-pub-";

/// What a member keeps: the 64-byte ML-KEM-1024 seed. Wiped from memory when dropped, and kept
/// on the heap so a move leaves no copy behind.
pub struct MemberKey(Box<Zeroizing<[u8; 64]>>);

/// What a member gives the owner, who adds it with `Store::add_member`.
#[derive(Clone)]
pub struct MemberPublicKey(EncapsulationKey<MlKem1024>);

impl MemberKey {
    /// A new random member key.
    pub fn generate() -> Self {
        let mut seed = Box::new(Zeroizing::new([0u8; 64]));
        getrandom::fill(&mut seed[..]).expect("the operating system's random generator failed");
        MemberKey(seed)
    }

    /// The public half, to give to the owner.
    pub fn public(&self) -> MemberPublicKey {
        MemberPublicKey(self.decapsulation_key().encapsulation_key().clone())
    }

    /// The key as one line of text, to keep in a private file.
    pub fn to_text(&self) -> Zeroizing<String> {
        super::hex_text(SECRET_PREFIX, &self.0[..])
    }

    /// Write to a new file that only this user can read; an existing file is never replaced.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), VathiDbError> {
        write_private(path.as_ref(), &self.to_text())
    }

    /// Read a member key file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, VathiDbError> {
        Self::parse(&read_small(path.as_ref(), 256)?)
    }

    /// Read a key written by `to_text`.
    pub fn parse(text: &str) -> Result<Self, VathiDbError> {
        let mut seed = Box::new(Zeroizing::new([0u8; 64]));
        let hex = text
            .trim()
            .strip_prefix(SECRET_PREFIX)
            .filter(|h| is_lower_hex(h));
        match hex.map(|h| hex::decode_to_slice(h, &mut seed[..])) {
            Some(Ok(())) => Ok(MemberKey(seed)),
            _ => Err(VathiDbError::BadSecret("not a member key".into())),
        }
    }

    /// The secret shared with whoever made `ciphertext` for this key. A wrong key gives a
    /// different secret, not an error, so nothing tells a guesser how close they came.
    pub(crate) fn open(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, VathiDbError> {
        let ct = Ciphertext::<MlKem1024>::try_from(ciphertext)
            .map_err(|_| VathiDbError::Authentication)?;
        Ok(Zeroizing::new(
            self.decapsulation_key().decapsulate(&ct).into(),
        ))
    }

    fn decapsulation_key(&self) -> DecapsulationKey<MlKem1024> {
        DecapsulationKey::from_seed(Seed::from(**self.0))
    }
}

impl MemberPublicKey {
    /// The public key as one line of text.
    pub fn to_text(&self) -> String {
        format!("{PUBLIC_PREFIX}{}", hex::encode(self.to_bytes()))
    }

    /// Read a public key written by `to_text`; refused unless it is a valid ML-KEM-1024 key.
    pub fn parse(text: &str) -> Result<Self, VathiDbError> {
        let bytes = text
            .trim()
            .strip_prefix(PUBLIC_PREFIX)
            .and_then(decode_hex_vec);
        Self::from_bytes(&bytes.unwrap_or_default())
    }

    /// The raw ML-KEM-1024 encapsulation key.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Read a raw ML-KEM-1024 encapsulation key; refused unless it is a valid one.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, VathiDbError> {
        let bad = || VathiDbError::BadSecret("not a member public key".into());
        let key = Key::<EncapsulationKey<MlKem1024>>::try_from(bytes).map_err(|_| bad())?;
        EncapsulationKey::new(&key)
            .map(MemberPublicKey)
            .map_err(|_| bad())
    }

    /// A new secret only this key's holder can recover, and the ciphertext they need for it.
    pub(crate) fn seal(&self) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
        let (ct, secret) = self.0.encapsulate();
        (ct.to_vec(), Zeroizing::new(secret.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_member_recovers_the_sealed_secret() {
        let pooja = MemberKey::generate();
        let (ct, secret) = pooja.public().seal();
        assert_eq!(*pooja.open(&ct).unwrap(), *secret);
        assert_ne!(*MemberKey::generate().open(&ct).unwrap(), *secret);
        assert!(pooja.open(&ct[1..]).is_err());
    }

    #[test]
    fn keys_round_trip_as_text_and_bad_text_is_refused() {
        let pooja = MemberKey::generate();
        let again = MemberKey::parse(&pooja.to_text()).unwrap();
        assert_eq!(*again.0, *pooja.0);
        let public = pooja.public().to_text();
        assert_eq!(MemberPublicKey::parse(&public).unwrap().to_text(), public);
        assert!(MemberKey::parse(&public).is_err());
        assert!(MemberPublicKey::parse(&pooja.to_text()).is_err());
        assert!(MemberPublicKey::parse(&public[..public.len() - 2]).is_err());
    }
}
