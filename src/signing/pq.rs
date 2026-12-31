//! ML-DSA (NIST FIPS 204) post-quantum signatures: ML-DSA-65, or ML-DSA-87 at the high level.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature,
    SigningKey, VerifyingKey,
};

use super::Level;

/// Length of an encoded ML-DSA-65 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 1952;

/// Length of an encoded ML-DSA-65 signature in bytes.
pub const SIGNATURE_LEN: usize = 3309;

/// Length of an encoded public key at `level`.
pub fn public_key_len(level: Level) -> usize {
    match level {
        Level::Standard => PUBLIC_KEY_LEN,
        Level::High => 2592,
    }
}

/// Length of an encoded signature at `level`.
pub fn signature_len(level: Level) -> usize {
    match level {
        Level::Standard => SIGNATURE_LEN,
        Level::High => 4627,
    }
}

/// An ML-DSA key pair, generated deterministically from a 32-byte seed (FIPS 204, Algorithm 6).
pub enum PqKey {
    /// ML-DSA-65.
    L65(Box<SigningKey<MlDsa65>>),
    /// ML-DSA-87.
    L87(Box<SigningKey<MlDsa87>>),
}

impl zeroize::ZeroizeOnDrop for PqKey {}

impl PqKey {
    /// The ML-DSA-65 key pair for this seed; the same seed always gives the same keys.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::at_level(seed, Level::Standard)
    }

    /// The key pair at `level` for this seed.
    pub fn at_level(seed: &[u8; 32], level: Level) -> Self {
        let seed = zeroize::Zeroizing::new(Seed::from(*seed));
        match level {
            Level::Standard => PqKey::L65(Box::new(SigningKey::from_seed(&seed))),
            Level::High => PqKey::L87(Box::new(SigningKey::from_seed(&seed))),
        }
    }

    /// The encoded public key.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            PqKey::L65(k) => k.verifying_key().encode().to_vec(),
            PqKey::L87(k) => k.verifying_key().encode().to_vec(),
        }
    }

    /// A hedged signature over `msg` (FIPS 204's default): fresh randomness each time, so a
    /// glitch while signing can't leak the key; `context` separates its uses. Each signature
    /// is checked before it is returned, and an empty one means signing failed.
    pub fn sign(&self, msg: &[u8], context: &[u8]) -> Vec<u8> {
        let pk = self.public_key();
        (0..3)
            .map(|_| self.sign_with(msg, context, &crate::crypto::random_bytes()))
            .find(|sig| verify(&pk, msg, sig, context))
            .unwrap_or_default()
    }

    /// FIPS 204 Algorithm 2 with the given 32 random bytes; all zeros is the deterministic form.
    fn sign_with(&self, msg: &[u8], context: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        match self {
            PqKey::L65(k) => sign_internal(k, msg, context, rnd),
            PqKey::L87(k) => sign_internal(k, msg, context, rnd),
        }
    }
}

fn sign_internal<P: MlDsaParams>(
    k: &SigningKey<P>,
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Vec<u8> {
    let Ok(len) = u8::try_from(ctx.len()) else {
        return Vec::new();
    };
    let prefix = [0, len];
    k.expanded_key()
        .sign_internal(&[&prefix, ctx, msg], &(*rnd).into())
        .encode()
        .to_vec()
}

/// True if `sig` is a valid ML-DSA signature of `msg` under `context` by `public_key`; the key's
/// length picks the parameter set.
pub fn verify(public_key: &[u8], msg: &[u8], sig: &[u8], context: &[u8]) -> bool {
    match Level::of_ml_dsa_key(public_key) {
        Some(Level::Standard) => verify_with::<MlDsa65>(public_key, msg, sig, context),
        Some(Level::High) => verify_with::<MlDsa87>(public_key, msg, sig, context),
        None => false,
    }
}

/// Decoded keys of recent signers, as decoding hashes the key and expands its matrix.
struct Decoded {
    raw: Vec<u8>,
    standard: Option<VerifyingKey<MlDsa65>>,
    high: Option<VerifyingKey<MlDsa87>>,
}

std::thread_local! {
    static DECODED: std::cell::RefCell<Vec<Decoded>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// How many signers' decoded keys each thread keeps.
const DECODED_KEEP: usize = 16;

/// Runs `f` on the decoded key `pk`, decoding it only if it is not among the recent ones.
fn with_decoded<R>(pk: &[u8], f: impl FnOnce(&Decoded) -> R) -> R {
    DECODED.with(|cache| {
        let mut cache = cache.borrow_mut();
        let at = match cache.iter().position(|d| d.raw == pk) {
            Some(at) => at,
            None => {
                let standard = EncodedVerifyingKey::<MlDsa65>::try_from(pk)
                    .ok()
                    .map(|k| VerifyingKey::decode(&k));
                let high = EncodedVerifyingKey::<MlDsa87>::try_from(pk)
                    .ok()
                    .map(|k| VerifyingKey::decode(&k));
                if cache.len() >= DECODED_KEEP {
                    cache.remove(0);
                }
                cache.push(Decoded {
                    raw: pk.to_vec(),
                    standard,
                    high,
                });
                cache.len() - 1
            }
        };
        f(&cache[at])
    })
}

fn verify_with<P: MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool
where
    Decoded: KeyOf<P>,
{
    let Some(sig) = EncodedSignature::<P>::try_from(sig)
        .ok()
        .and_then(|s| Signature::<P>::decode(&s))
    else {
        return false;
    };
    with_decoded(pk, |d| {
        d.key()
            .is_some_and(|k| k.verify_with_context(msg, ctx, &sig))
    })
}

/// The decoded key for parameter set `P`, if the raw key has that length.
trait KeyOf<P: MlDsaParams> {
    fn key(&self) -> Option<&VerifyingKey<P>>;
}

impl KeyOf<MlDsa65> for Decoded {
    fn key(&self) -> Option<&VerifyingKey<MlDsa65>> {
        self.standard.as_ref()
    }
}

impl KeyOf<MlDsa87> for Decoded {
    fn key(&self) -> Option<&VerifyingKey<MlDsa87>> {
        self.high.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_high_level_signs_with_ml_dsa_87() {
        let key = PqKey::at_level(&[3; 32], Level::High);
        let (pk, sig) = (key.public_key(), key.sign(b"Pooja", b"c"));
        assert_eq!(pk.len(), public_key_len(Level::High));
        assert_eq!(sig.len(), signature_len(Level::High));
        assert!(verify(&pk, b"Pooja", &sig, b"c"));
        assert!(!verify(&pk, b"pooja", &sig, b"c"));
        let low = PqKey::from_seed(&[3; 32]).public_key();
        assert!(!verify(&low, b"Pooja", &sig, b"c"));
    }

    #[test]
    fn signatures_are_hedged_and_match_fips_204_when_randomness_is_zero() {
        let key = PqKey::from_seed(&[5; 32]);
        let (a, b) = (key.sign(b"from Pooja", b"c"), key.sign(b"from Pooja", b"c"));
        assert_ne!(a, b);
        let pk = key.public_key();
        assert!(verify(&pk, b"from Pooja", &a, b"c") && verify(&pk, b"from Pooja", &b, b"c"));
        let PqKey::L65(k) = &key else { unreachable!() };
        let det = k
            .expanded_key()
            .sign_deterministic(b"from Pooja", b"c")
            .unwrap();
        assert_eq!(
            key.sign_with(b"from Pooja", b"c", &[0; 32]),
            det.encode().to_vec()
        );
    }
}
