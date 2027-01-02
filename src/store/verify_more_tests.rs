use super::verify::*;
use crate::Labels;
use crate::VathiDbError;
use crate::chain::{Body, GENESIS, Record};
use crate::signing::Identity;
use crate::store::seal::Seal;
use crate::store::signers::PqSigner;

const DB: [u8; 16] = [3; 16];
const L: Labels = Labels::Current;

fn pq(id: &Identity) -> Vec<PqSigner> {
    vec![PqSigner {
        ed25519: id.public_key(),
        key: id.public().ml_dsa,
        since: 0,
    }]
}

fn body(time: Option<u64>) -> Body {
    Body {
        ciphertext: "00".into(),
        cipher: crate::crypto::LAYERED_SIV.into(),
        time,
    }
}

#[test]
fn a_record_signed_after_another_head_breaks_the_chain() {
    let id = Identity::generate();
    let (trusted, keys) = ([id.public_key()], pq(&id));
    let trust = Trust {
        trusted: &trusted,
        pq: &keys,
        ..Trust::default()
    };
    let r = Record::new_signed(&id, L, &DB, 0, [9; 32], "00".into());
    assert!(matches!(
        verify_chain(&[r.clone().into()], L, &DB, trust),
        Err(VathiDbError::BrokenChain(0))
    ));
    assert!(verify_new(&r, &GENESIS, L, &DB, trust, false).is_err());
    assert!(verify_new(&r, &[9; 32], L, &DB, trust, false).is_ok());
}

#[test]
fn a_timed_record_needs_an_ml_dsa_key() {
    let id = Identity::generate();
    let trusted = [id.public_key()];
    let trust = Trust {
        trusted: &trusted,
        ..Trust::default()
    };
    let r = Record::new_ed25519(&id, L, &DB, 0, GENESIS, body(Some(1)));
    assert!(matches!(
        verify_chain(&[r.into()], L, &DB, trust),
        Err(VathiDbError::NotPostQuantum(0))
    ));
}

#[test]
fn a_seal_does_not_excuse_a_bad_signature_the_record_carries() {
    let id = Identity::generate();
    let (trusted, keys) = ([id.public_key()], pq(&id));
    let mut r = Record::new_ed25519(&id, L, &DB, 0, GENESIS, body(None));
    r.pq_signature = Some("00".into());
    let seals = [Seal::new(&id, L, &DB, 0, &r, false)];
    let trust = Trust {
        trusted: &trusted,
        pq: &keys,
        seals: &seals,
        ..Trust::default()
    };
    assert!(verify_chain(&[r.into()], L, &DB, trust).is_err());
}
