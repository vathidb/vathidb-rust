//! Hybrid signatures: Ed25519 and ML-DSA on every record, plus optional SLH-DSA.

mod level;
pub mod pq;
pub mod slh;

use std::sync::OnceLock;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::Labels;
pub use level::Level;

/// A signer's two public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicSigner {
    /// Ed25519 public key (32 bytes); also the signer's ID.
    pub ed25519: [u8; 32],
    /// ML-DSA public key: 1952 bytes for ML-DSA-65, 2592 for ML-DSA-87.
    pub ml_dsa: Vec<u8>,
}

/// An Ed25519 and an ML-DSA key pair, both derived from one 32-byte seed.
pub struct Identity {
    ed: SigningKey,
    labels: Labels,
    level: Level,
    pq: pq::PqKey,
    slh_seed: Zeroizing<[u8; 32]>,
    // Built on first use: SLH-DSA key generation is slow and most writes don't need it.
    slh: OnceLock<slh::SlhKey>,
}

// Every field wipes itself: the Ed25519, ML-DSA and SLH-DSA keys and the seed.
impl zeroize::ZeroizeOnDrop for Identity {}

impl Identity {
    /// A new random identity, with ML-DSA-65 keys (`at_level` for stronger ones). Its seed is never shown, so it can't sign again once dropped; to
    /// keep a signer, make 32 random bytes yourself, store them safely and use `from_bytes`.
    pub fn generate() -> Self {
        Self::from_bytes(&Zeroizing::new(crate::crypto::random_bytes::<32>()))
    }

    /// Rebuild an identity from its 32-byte secret seed, with ML-DSA-65 keys; a signer
    /// upgraded with `Store::upgrade_signer` signs with `at_level`.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self::from_seed(seed, Labels::Current)
    }

    /// An identity whose post-quantum keys are derived under `labels`; a database's owner
    /// uses the database's own labels.
    pub fn from_seed(seed: &[u8; 32], labels: Labels) -> Self {
        Self::with_level(seed, labels, Level::Standard)
    }

    /// An identity whose post-quantum keys are at `level`; its Ed25519 key, and so its ID, is
    /// the same at every level.
    pub fn with_level(seed: &[u8; 32], labels: Labels, level: Level) -> Self {
        let pq_label = format!("v1 {} seed", level.ml_dsa());
        Identity {
            ed: SigningKey::from_bytes(seed),
            labels,
            level,
            pq: pq::PqKey::at_level(&pq_seed(seed, &labels.label(&pq_label)), level),
            slh_seed: pq_seed(seed, &labels.label("v1 slh-dsa seed")),
            slh: OnceLock::new(),
        }
    }

    /// The same signer with post-quantum keys at `level`.
    pub fn at_level(&self, level: Level) -> Self {
        Self::with_level(&self.ed.to_bytes(), self.labels, level)
    }

    /// The strength of this identity's post-quantum keys.
    pub fn level(&self) -> Level {
        self.level
    }

    /// The Ed25519 public key, which also identifies the signer.
    pub fn public_key(&self) -> [u8; 32] {
        self.ed.verifying_key().to_bytes()
    }

    /// Both public keys, for adding this identity as a trusted signer.
    pub fn public(&self) -> PublicSigner {
        PublicSigner {
            ed25519: self.public_key(),
            ml_dsa: self.pq.public_key(),
        }
    }

    /// Ed25519 signature of a message.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.ed.sign(msg).to_bytes()
    }

    /// ML-DSA signature of a message under `context`.
    pub fn sign_pq(&self, msg: &[u8], context: &[u8]) -> Vec<u8> {
        self.pq.sign(msg, context)
    }

    /// The SLH-DSA public key.
    pub fn slh_public_key(&self) -> Vec<u8> {
        self.slh_key().public_key()
    }

    /// SLH-DSA signature of a message under `context`.
    pub fn sign_slh(&self, msg: &[u8], context: &[u8]) -> Vec<u8> {
        self.slh_key().sign(msg, context)
    }

    fn slh_key(&self) -> &slh::SlhKey {
        self.slh
            .get_or_init(|| slh::SlhKey::at_level(&self.slh_seed, self.level))
    }
}

/// An independent seed for one post-quantum key.
fn pq_seed(seed: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    // A 32-byte output is always within HKDF's limit.
    crate::crypto::hkdf(None, seed, info).unwrap_or_default()
}

/// True if `sig` is a valid Ed25519 signature of `msg` by `public_key`.
/// Uses strict verification, which also rejects weak (small-order) keys and malleable signatures.
pub fn verify(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(public_key) {
        Ok(vk) => vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_signatures_verify_and_reject_changes() {
        let id = Identity::generate();
        let public = id.public();
        assert!(verify(&id.public_key(), b"hello", &id.sign(b"hello")));
        assert!(!verify(&id.public_key(), b"hellO", &id.sign(b"hello")));
        let sig = id.sign_pq(b"hello", b"ctx");
        assert_eq!(sig.len(), pq::SIGNATURE_LEN);
        assert_eq!(public.ml_dsa.len(), pq::PUBLIC_KEY_LEN);
        assert!(pq::verify(&public.ml_dsa, b"hello", &sig, b"ctx"));
        assert!(!pq::verify(&public.ml_dsa, b"hellO", &sig, b"ctx"));
        assert!(!pq::verify(&public.ml_dsa, b"hello", &sig, b"other"));
    }

    #[test]
    fn same_seed_gives_same_keys() {
        let seed = [9u8; 32];
        assert_eq!(
            Identity::from_bytes(&seed).public(),
            Identity::from_bytes(&seed).public()
        );
    }

    #[test]
    fn signatures_from_another_key_are_rejected() {
        let (a, b) = (Identity::generate(), Identity::generate());
        assert!(!pq::verify(
            &b.public().ml_dsa,
            b"m",
            &a.sign_pq(b"m", b"c"),
            b"c"
        ));
    }
}
