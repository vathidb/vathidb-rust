use super::*;
use crate::chain::{Body, GENESIS};

const DB: [u8; 16] = [3; 16];
const L: Labels = Labels::Current;

fn key(id: &Identity, since: u64) -> SignerKey {
    SignerKey {
        ed25519: id.public_key(),
        key: id.public().ml_dsa,
        since,
    }
}

fn slh_key(id: &Identity) -> SignerKey {
    SignerKey {
        ed25519: id.public_key(),
        key: id.slh_public_key(),
        since: 0,
    }
}

/// Records by `authors[i]`, chained from the first.
fn chain(authors: &[&Identity]) -> Vec<Arc<Record>> {
    let mut out: Vec<Arc<Record>> = Vec::new();
    for (i, a) in authors.iter().enumerate() {
        let prev = out.last().map_or(GENESIS, |r| r.hash());
        let body = Body {
            ciphertext: "00".into(),
            cipher: crate::crypto::LAYERED_SIV.into(),
            time: None,
        };
        out.push(Record::new_ed25519(a, L, &DB, i as u64, prev, body).into());
    }
    out
}

fn seal(id: &Identity, records: &[Arc<Record>], first: u64, last: usize) -> Seal {
    Seal::new(id, L, &DB, first, &records[last], false)
}

#[test]
fn the_seal_signs_its_own_message_in_its_own_context() {
    let id = Identity::generate();
    let recs = chain(&[&id, &id]);
    let s = seal(&id, &recs, 0, 1);
    let msg = format!(
        "vathidb seal v1|db={}|author={}|first=0|last=1|head={}",
        hex::encode(DB),
        s.author,
        s.head
    );
    let sig = hex::decode(&s.pq_signature).unwrap();
    assert!(pq::verify(
        &key(&id, 0).key,
        msg.as_bytes(),
        &sig,
        b"vathidb seal v1"
    ));
}

#[test]
fn a_seal_checks_only_against_its_own_records_database_and_keys() {
    let id = Identity::generate();
    let recs = chain(&[&id, &id, &id]);
    let keys = [key(&id, 0)];
    let ok = seal(&id, &recs, 0, 2);
    assert!(ok.check(&recs, L, &DB, (&keys, &[])).is_ok());
    assert!(
        seal(&id, &recs, 2, 2)
            .check(&recs, L, &DB, (&keys, &[]))
            .is_ok()
    );
    let bad = |s: &Seal, db: &[u8]| s.check(&recs, L, db, (&keys, &[])).is_err();
    assert!(bad(&ok, &[4; 16]));
    let mut moved = ok.clone();
    moved.first = 1;
    assert!(bad(&moved, &DB));
    let mut backwards = seal(&id, &recs, 0, 1);
    backwards.first = 2;
    assert!(matches!(
        backwards.check(&recs, L, &DB, (&keys, &[])),
        Err(VathiDbError::BrokenChain(1))
    ));
    let mut wrong_head = ok.clone();
    wrong_head.head = hex::encode(recs[1].hash());
    assert!(matches!(
        wrong_head.check(&recs, L, &DB, (&keys, &[])),
        Err(VathiDbError::BrokenChain(2))
    ));
    let mut forged = ok.clone();
    forged.pq_signature = seal(&id, &recs, 1, 2).pq_signature;
    assert!(bad(&forged, &DB));
}

#[test]
fn an_slh_key_needs_its_signature_and_both_must_be_right() {
    let id = Identity::generate();
    let recs = chain(&[&id]);
    let (pq_keys, slh_keys) = ([key(&id, 0)], [slh_key(&id)]);
    let both = Seal::new(&id, L, &DB, 0, &recs[0], true);
    assert!(both.check(&recs, L, &DB, (&pq_keys, &slh_keys)).is_ok());
    let no_slh = seal(&id, &recs, 0, 0);
    assert!(no_slh.check(&recs, L, &DB, (&pq_keys, &slh_keys)).is_err());
    let mut bad_pq = both.clone();
    bad_pq.pq_signature = "00".into();
    assert!(bad_pq.check(&recs, L, &DB, (&pq_keys, &slh_keys)).is_err());
}

#[test]
fn check_returns_the_seals_touching_the_range_and_refuses_a_bad_one() {
    let id = Identity::generate();
    let recs = chain(&[&id, &id, &id, &id, &id]);
    let keys = [key(&id, 0)];
    let seals = [seal(&id, &recs, 1, 2)];
    let count = |from, to| {
        check(&seals, &recs, (from, to), L, &DB, (&keys, &[]))
            .unwrap()
            .len()
    };
    assert_eq!(count(0, 5), 1);
    assert_eq!(count(2, 3), 1);
    assert_eq!(count(0, 2), 1);
    assert_eq!(count(0, 1), 0);
    assert_eq!(count(3, 5), 0);
    let mut bad = seals.clone();
    bad[0].pq_signature = "00".into();
    assert!(check(&bad, &recs, (0, 5), L, &DB, (&keys, &[])).is_err());
}

#[test]
fn a_seal_read_from_the_log_must_fit_the_records_and_come_once() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let recs = chain(&[&a, &a, &a, &a]);
    let s = seal(&a, &recs, 0, 2);
    assert!(in_place(&s, &[], 3));
    assert!(in_place(&s, &[], 4));
    assert!(!in_place(&s, &[], 2));
    let mut backwards = s.clone();
    backwards.first = 3;
    assert!(!in_place(&backwards, &[], 4));
    let later = seal(&a, &recs, 3, 3);
    assert!(!in_place(&s, std::slice::from_ref(&later), 4));
    let earlier = seal(&a, &recs, 0, 1);
    assert!(in_place(&s, std::slice::from_ref(&earlier), 4));
    assert!(!in_place(&s, std::slice::from_ref(&s), 4));
    let other = chain(&[&b, &b, &b]);
    let same_last = seal(&b, &other, 0, 2);
    assert!(in_place(&s, std::slice::from_ref(&same_last), 4));
}

#[test]
fn a_seal_covers_only_its_authors_records_made_with_the_same_keys() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let recs = chain(&[&a, &a, &b, &a, &a, &a]);
    let keys = [key(&a, 0)];
    let (first, second) = (seal(&a, &recs, 0, 2), seal(&a, &recs, 4, 5));
    let valid = [&first, &second];
    let covered = |i: usize, ks: &[SignerKey]| covers(&valid, &recs[i], (ks, &[]));
    assert!(covered(0, &keys) && covered(1, &keys));
    assert!(covered(5, &keys) && covered(4, &keys));
    assert!(!covered(2, &keys), "another author's record");
    assert!(!covered(3, &keys), "before the second seal's first record");
    let new_key = SignerKey {
        since: 1,
        ..key(&a, 0)
    };
    let rotated = [
        key(&a, 0),
        SignerKey {
            key: vec![9; 8],
            ..new_key.clone()
        },
    ];
    assert!(
        !covered(1, &rotated),
        "the ML-DSA key changed after the seal's first record"
    );
    let late_slh = [SignerKey {
        since: 1,
        ..slh_key(&a)
    }];
    assert!(
        !covers(&valid, &recs[1], (&keys, &late_slh)),
        "an SLH-DSA key came later"
    );
    let mut stranger = (*recs[0]).clone();
    stranger.author = "zz".into();
    assert!(!covers(&valid, &stranger, (&keys, &[])));
}
