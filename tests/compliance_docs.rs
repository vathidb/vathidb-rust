//! docs/CRYPTOGRAPHY.md describes the signed bytes and the record hash; the code must match it.

use sha2::{Digest, Sha256};
use vathidb::Labels;
use vathidb::chain::{Body, GENESIS, Record};
use vathidb::signing::Identity;

fn record() -> (Record, [u8; 16]) {
    let db = [7u8; 16];
    let pooja = Identity::generate();
    (
        Record::new_ed25519(
            &pooja,
            Labels::Current,
            &db,
            0,
            GENESIS,
            Body {
                ciphertext: "ab".into(),
                cipher: vathidb::crypto::LAYERED_SIV.into(),
                time: Some(5),
            },
        )
        .with_pq(&pooja),
        db,
    )
}

#[test]
fn the_documented_signed_message_is_what_gets_signed() {
    let (r, db) = record();
    let documented = format!(
        "vathidb record v2|db={}|cipher={}|time=5|{}|{}|{}|{}",
        hex::encode(db),
        r.cipher.as_deref().unwrap(),
        r.id,
        r.prev_hash,
        r.ciphertext,
        r.author
    );
    assert_eq!(r.signed_message(), documented.into_bytes());
    let docs = std::fs::read_to_string("docs/CRYPTOGRAPHY.md").unwrap();
    assert!(
        docs.contains(
            "|db=<salt>|cipher=<cipher>|time=<ms>|<id>|<prev_hash>|<ciphertext>|<author>"
        )
    );
}

#[test]
fn the_documented_record_hash_is_what_the_chain_uses() {
    let (r, _) = record();
    let mut h = Sha256::new();
    h.update(r.signed_message());
    h.update(r.signature.as_bytes());
    h.update(b"|pq|");
    h.update(r.pq_signature.as_ref().unwrap().as_bytes());
    let documented: [u8; 32] = h.finalize().into();
    assert_eq!(r.hash(), documented);
}
