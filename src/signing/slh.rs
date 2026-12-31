//! SLH-DSA (NIST FIPS 205): hash-based signatures whose security rests only on SHA-256.
//! SLH-DSA-SHA2-128s, or SLH-DSA-SHA2-256s at the high level.

use slh_dsa::{ParameterSet, Sha2_128s, Sha2_256s, Signature, SigningKey, VerifyingKey};

use super::Level;
use crate::crypto::hkdf;

const INFO_SEEDS: &[u8] = b"slh-dsa seeds";
const INFO_PK_SEED: &[u8] = b"slh-dsa public seed";
const INFO_256S: [&[u8]; 3] = [
    b"slh-dsa-256s sk seed",
    b"slh-dsa-256s sk prf",
    b"slh-dsa-256s pk seed",
];

/// Length of an encoded SLH-DSA-SHA2-128s public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an encoded SLH-DSA-SHA2-128s signature in bytes.
pub const SIGNATURE_LEN: usize = 7856;

/// Length of an encoded public key at `level`.
pub fn public_key_len(level: Level) -> usize {
    match level {
        Level::Standard => PUBLIC_KEY_LEN,
        Level::High => 64,
    }
}

/// Length of an encoded signature at `level`.
pub fn signature_len(level: Level) -> usize {
    match level {
        Level::Standard => SIGNATURE_LEN,
        Level::High => 29792,
    }
}

/// An SLH-DSA key pair, derived deterministically from a 32-byte seed.
pub enum SlhKey {
    /// SLH-DSA-SHA2-128s.
    S128(Box<SigningKey<Sha2_128s>>),
    /// SLH-DSA-SHA2-256s.
    S256(Box<SigningKey<Sha2_256s>>),
}

impl zeroize::ZeroizeOnDrop for SlhKey {}

impl SlhKey {
    /// The SLH-DSA-SHA2-128s key pair for this seed; the same seed always gives the same keys.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::at_level(seed, Level::Standard)
    }

    /// The key pair at `level` for this seed.
    pub fn at_level(seed: &[u8; 32], level: Level) -> Self {
        // A 32-byte output is always within HKDF's limit.
        let derive = |info| hkdf(None, seed, info).unwrap_or_default();
        match level {
            Level::Standard => {
                let (seeds, pk_seed) = (derive(INFO_SEEDS), derive(INFO_PK_SEED));
                let (sk_seed, sk_prf) = seeds.split_at(16);
                let key = SigningKey::slh_keygen_internal(sk_seed, sk_prf, &pk_seed[..16]);
                SlhKey::S128(Box::new(key))
            }
            Level::High => {
                let [a, b, c] = INFO_256S.map(derive);
                SlhKey::S256(Box::new(SigningKey::slh_keygen_internal(&*a, &*b, &*c)))
            }
        }
    }

    /// The encoded public key.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            SlhKey::S128(k) => k.as_ref().as_ref().to_vec(),
            SlhKey::S256(k) => k.as_ref().as_ref().to_vec(),
        }
    }

    /// A randomized signature over `msg` (FIPS 205's hedged form); `context` separates its
    /// uses. Each signature is checked before it is returned, and an empty one means it failed.
    pub fn sign(&self, msg: &[u8], context: &[u8]) -> Vec<u8> {
        let pk = self.public_key();
        (0..3)
            .map(|_| self.sign_once(msg, context))
            .find(|sig| verify(&pk, msg, sig, context))
            .unwrap_or_default()
    }

    fn sign_once(&self, msg: &[u8], context: &[u8]) -> Vec<u8> {
        match self {
            SlhKey::S128(k) => sign_with(k, msg, context, 16),
            SlhKey::S256(k) => sign_with(k, msg, context, 32),
        }
    }
}

/// Signs with `n` fresh random bytes, the parameter set's security parameter.
fn sign_with<P: ParameterSet>(key: &SigningKey<P>, msg: &[u8], ctx: &[u8], n: usize) -> Vec<u8> {
    let rnd = crate::crypto::random_bytes::<32>();
    key.try_sign_with_context(msg, ctx, Some(&rnd[..n]))
        .map(|s| s.to_bytes().to_vec())
        .unwrap_or_default()
}

/// True if `sig` is a valid SLH-DSA signature of `msg` under `context` by `public_key`; the key's
/// length picks the parameter set.
pub fn verify(public_key: &[u8], msg: &[u8], sig: &[u8], context: &[u8]) -> bool {
    match Level::of_slh_key(public_key) {
        Some(Level::Standard) => verify_with::<Sha2_128s>(public_key, msg, sig, context),
        Some(Level::High) => verify_with::<Sha2_256s>(public_key, msg, sig, context),
        None => false,
    }
}

fn verify_with<P: ParameterSet>(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        VerifyingKey::<P>::try_from(pk),
        Signature::<P>::try_from(sig),
    ) else {
        return false;
    };
    pk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_verifies_and_rejects_changes() {
        let key = SlhKey::from_seed(&[7; 32]);
        let pk = key.public_key();
        let sig = key.sign(b"from Pooja", b"c");
        assert_eq!((pk.len(), sig.len()), (PUBLIC_KEY_LEN, SIGNATURE_LEN));
        assert!(verify(&pk, b"from Pooja", &sig, b"c"));
        assert!(!verify(&pk, b"from pooja", &sig, b"c"));
        assert!(!verify(&pk, b"from Pooja", &sig, b"d"));
        let other = SlhKey::from_seed(&[8; 32]).public_key();
        assert!(!verify(&other, b"from Pooja", &sig, b"c"));
        assert_eq!(pk, SlhKey::from_seed(&[7; 32]).public_key());
        assert_ne!(sig, key.sign(b"from Pooja", b"c"));
    }

    #[test]
    fn the_high_level_signs_with_sha2_256s() {
        let key = SlhKey::at_level(&[7; 32], Level::High);
        let pk = key.public_key();
        let sig = key.sign(b"from Pooja", b"c");
        assert_eq!((pk.len(), sig.len()), (64, signature_len(Level::High)));
        assert!(verify(&pk, b"from Pooja", &sig, b"c"));
        assert!(!verify(&pk, b"from pooja", &sig, b"c"));
    }
}
