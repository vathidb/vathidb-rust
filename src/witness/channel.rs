//! Post-quantum encryption of one request and its answer. The client sends a fresh ML-KEM-1024
//! key; the witness encapsulates a secret to it and signs the exchange with its cosigning keys,
//! so a pinned client knows who it talks to. Both lines then travel encrypted, under keys that
//! exist for this connection only: a recorded connection stays secret if a key leaks later.
//!
//! - client: `PQ <ML-KEM-1024 key in hex>`
//! - witness: `PQ <ciphertext in hex> <signature>`
//! - client: the request, encrypted, in hex; witness: the answer, encrypted, in hex.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::VathiDbError;
use crate::crypto::{self, Key, MemberKey, MemberPublicKey};
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::signing::{self, Identity, PublicSigner, pq};

/// ML-DSA context for the exchange, so its signature can't pass as any other.
const CONTEXT: &[u8] = b"vathidb pq channel";

/// The keys for one connection: one per direction.
pub(super) struct Channel {
    request: Key,
    answer: Key,
}

/// The witness's signature on one exchange.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    ed25519: String,
    ml_dsa: String,
}

/// What the witness signs and both keys are bound to: the client's key and the ciphertext.
fn transcript(key: &[u8], ct: &[u8]) -> Vec<u8> {
    let digest = Sha256::new().chain_update(key).chain_update(ct).finalize();
    format!("vathidb|pq channel|v1|exchange={}", hex::encode(digest)).into_bytes()
}

impl Channel {
    fn new(secret: &[u8; 32], exchange: &[u8]) -> Result<Self, VathiDbError> {
        let key = |dir: &str| -> Result<Key, VathiDbError> {
            let info = [exchange, b"|", dir.as_bytes()].concat();
            Ok(Key::from_bytes(*crypto::hkdf(None, secret, &info)?))
        };
        Ok(Channel {
            request: key("request")?,
            answer: key("answer")?,
        })
    }

    /// The witness's side: answer the client's `PQ` line, and the keys for this connection.
    pub fn accept(identity: &Identity, hello: &str) -> Result<(String, Self), VathiDbError> {
        let bad = || VathiDbError::Witness("bad PQ key".into());
        let key = decode_hex_vec(hello).ok_or_else(bad)?;
        let (ct, secret) = MemberPublicKey::from_bytes(&key).map_err(|_| bad())?.seal();
        let msg = transcript(&key, &ct);
        let signed = Signed {
            ed25519: hex::encode(identity.sign(&msg)),
            ml_dsa: hex::encode(identity.sign_pq(&msg, CONTEXT)),
        };
        let line = format!("PQ {} {}", hex::encode(&ct), json(&signed));
        Ok((line, Channel::new(&secret, &msg)?))
    }

    /// Encrypt an answer to send.
    pub fn seal_answer(&self, answer: &str) -> Result<String, VathiDbError> {
        Ok(hex::encode(crypto::encrypt(
            &self.answer,
            answer.as_bytes(),
            b"answer",
        )?))
    }

    /// Decrypt a request that came in.
    pub fn open_request(&self, line: &str) -> Result<String, VathiDbError> {
        open(&self.request, line, b"request")
    }

    /// Decrypt an answer that came in.
    pub fn open_answer(&self, line: &str) -> Result<String, VathiDbError> {
        open(&self.answer, line, b"answer")
    }

    /// Encrypt a request to send.
    pub fn seal_request(&self, request: &str) -> Result<String, VathiDbError> {
        Ok(hex::encode(crypto::encrypt(
            &self.request,
            request.as_bytes(),
            b"request",
        )?))
    }
}

/// The client's side: a fresh key, and the line that offers it.
pub(super) fn hello() -> (MemberKey, String) {
    let key = MemberKey::generate();
    let line = format!("PQ {}", hex::encode(key.public().to_bytes()));
    (key, line)
}

/// The client's side: the keys for this connection from the witness's `PQ` answer. With
/// `pinned`, the exchange must be signed by that witness.
pub(super) fn finish(
    key: &MemberKey,
    reply: &str,
    pinned: Option<&PublicSigner>,
) -> Result<Channel, VathiDbError> {
    let bad = || VathiDbError::Witness(format!("unexpected answer to PQ: {reply:.40}"));
    let (ct_hex, signed) = reply
        .strip_prefix("PQ ")
        .and_then(|r| r.split_once(' '))
        .ok_or_else(bad)?;
    let ct = decode_hex_vec(ct_hex).ok_or_else(bad)?;
    let secret = key.open(&ct)?;
    let public = key.public().to_bytes();
    let signed: Signed = serde_json::from_str(signed).map_err(|_| bad())?;
    let msg = transcript(&public, &ct);
    if let Some(p) = pinned {
        let ed = decode_hex::<64>(&signed.ed25519);
        let ml = decode_hex_vec(&signed.ml_dsa).unwrap_or_default();
        let valid = ed.is_some_and(|s| signing::verify(&p.ed25519, &msg, &s))
            && pq::verify(&p.ml_dsa, &msg, &ml, CONTEXT);
        if !valid {
            return Err(VathiDbError::Witness(
                "PQ exchange not signed by the pinned witness".into(),
            ));
        }
    }
    Channel::new(&secret, &msg)
}

fn open(key: &Key, line: &str, aad: &[u8]) -> Result<String, VathiDbError> {
    let bad = || VathiDbError::Witness("an encrypted line failed to decrypt".into());
    let data = decode_hex_vec(line).ok_or_else(bad)?;
    let plain = crypto::decrypt(key, &data, aad).map_err(|_| bad())?;
    String::from_utf8(plain.to_vec()).map_err(|_| bad())
}

fn json(signed: &Signed) -> String {
    serde_json::to_string(signed).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(
        pinned: Option<&PublicSigner>,
        witness: &Identity,
    ) -> Result<(Channel, Channel), VathiDbError> {
        let (key, hello) = hello();
        let (offer, theirs) = Channel::accept(witness, hello.strip_prefix("PQ ").unwrap())?;
        Ok((finish(&key, &offer, pinned)?, theirs))
    }

    #[test]
    fn each_side_reads_only_what_the_other_sent() {
        let w = Identity::generate();
        let (ours, theirs) = pair(Some(&w.public()), &w).unwrap();
        let sent = ours.seal_request("LOAD pooja").unwrap();
        assert_eq!(theirs.open_request(&sent).unwrap(), "LOAD pooja");
        // An answer key never opens a request, so a line can't be reflected back.
        assert!(ours.open_answer(&sent).is_err());
        let mut tampered = sent.into_bytes();
        tampered[0] ^= 1;
        assert!(
            theirs
                .open_request(&String::from_utf8(tampered).unwrap())
                .is_err()
        );
        let answer = theirs.seal_answer("NONE").unwrap();
        assert_eq!(ours.open_answer(&answer).unwrap(), "NONE");
    }

    #[test]
    fn an_answer_from_an_earlier_connection_is_refused() {
        let w = Identity::generate();
        let (_, first) = pair(Some(&w.public()), &w).unwrap();
        let (ours, _) = pair(Some(&w.public()), &w).unwrap();
        let old = first.seal_answer("OK").unwrap();
        assert!(
            ours.open_answer(&old).is_err(),
            "a replayed answer was accepted"
        );
    }

    #[test]
    fn a_pinned_client_refuses_an_exchange_by_another_witness() {
        let (w, other) = (Identity::generate(), Identity::generate());
        assert!(pair(Some(&other.public()), &w).is_err());
        assert!(pair(None, &w).is_ok());
    }
}
