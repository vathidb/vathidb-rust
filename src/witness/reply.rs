//! Signed answers to `LOAD`: the witness signs what it found, or that it found nothing, together
//! with the client's fresh nonce, so an impostor can't answer `NONE` and an old answer can't be
//! replayed.

use serde::{Deserialize, Serialize};

use crate::VathiDbError;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::signing::{self, Identity, PublicSigner, pq};

/// ML-DSA context for load answers, so they can't pass as any other signature.
const CONTEXT: &[u8] = b"vathidb load";

/// The answer that stands for "no anchor kept".
pub(super) const NONE: &str = "NONE";

/// A witness's signature on one answer to `LOAD`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LoadProof {
    ed25519: String,
    ml_dsa: String,
}

/// The bytes both signatures cover; `answer` is the anchor found, or `NONE`.
fn message(witness: &[u8; 32], salt: &[u8], nonce: &[u8; 32], answer: &str) -> Vec<u8> {
    format!(
        "vathidb|load|v1|witness={}|salt={}|nonce={}|answer={answer}",
        hex::encode(witness),
        hex::encode(salt),
        hex::encode(nonce)
    )
    .into_bytes()
}

impl LoadProof {
    /// `identity` signs that it answered `answer` for `salt` to the request carrying `nonce`.
    pub fn sign(identity: &Identity, salt: &[u8], nonce: &[u8; 32], answer: &str) -> String {
        let msg = message(&identity.public_key(), salt, nonce, answer);
        let proof = LoadProof {
            ed25519: hex::encode(identity.sign(&msg)),
            ml_dsa: hex::encode(identity.sign_pq(&msg, CONTEXT)),
        };
        serde_json::to_string(&proof).unwrap_or_default()
    }

    /// True if `key` signed `answer` for `salt` and `nonce`; both signatures must hold.
    pub fn verify(
        proof: &str,
        key: &PublicSigner,
        salt: &[u8],
        nonce: &[u8; 32],
        answer: &str,
    ) -> bool {
        let Ok(p) = serde_json::from_str::<LoadProof>(proof) else {
            return false;
        };
        let msg = message(&key.ed25519, salt, nonce, answer);
        let ed = decode_hex::<64>(&p.ed25519);
        let ml = decode_hex_vec(&p.ml_dsa).unwrap_or_default();
        ed.is_some_and(|s| signing::verify(&key.ed25519, &msg, &s))
            && pq::verify(&key.ml_dsa, &msg, &ml, CONTEXT)
    }
}

/// Split a signed answer into what was found (`None` for `NONE`) and its proof.
pub(super) fn split(reply: &str) -> Result<(Option<&str>, &str), VathiDbError> {
    let bad = || VathiDbError::Witness(format!("unexpected answer {reply:?}"));
    if let Some(proof) = reply.strip_prefix("NONE ") {
        return Ok((None, proof));
    }
    let rest = reply.strip_prefix("FOUND ").ok_or_else(bad)?;
    let (anchor, proof) = rest.split_once(' ').ok_or_else(bad)?;
    Ok((Some(anchor), proof))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_load_answer_holds_only_for_its_witness_salt_nonce_and_answer() {
        let (w, other) = (Identity::generate(), Identity::generate());
        let (salt, nonce) = ([3u8; 16], [9u8; 32]);
        let p = LoadProof::sign(&w, &salt, &nonce, NONE);
        assert!(LoadProof::verify(&p, &w.public(), &salt, &nonce, NONE));
        assert!(!LoadProof::verify(&p, &other.public(), &salt, &nonce, NONE));
        assert!(!LoadProof::verify(&p, &w.public(), &[4; 16], &nonce, NONE));
        assert!(!LoadProof::verify(&p, &w.public(), &salt, &[8; 32], NONE));
        assert!(!LoadProof::verify(&p, &w.public(), &salt, &nonce, "{}"));
        assert!(!LoadProof::verify("{}", &w.public(), &salt, &nonce, NONE));
    }
}
