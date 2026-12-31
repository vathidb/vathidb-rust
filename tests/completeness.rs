//! Completeness proofs: a query on an indexed field provably returns every match.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::json;
use vathidb::Store;
use vathidb::btree::Proof;
use vathidb::query::Filter;

fn team(name: &str) -> Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    // Enough documents that the index spans many tree nodes.
    s.batch(|b| {
        for age in 0..300 {
            let doc = format!(r#"{{"name":"Pooja {age}","age":{age}}}"#);
            b.insert(&pooja, "people", &format!("pooja-{age}"), doc.as_bytes())?;
        }
        Ok(())
    })
    .unwrap();
    s.create_index("people", "age").unwrap();
    s
}

/// The state a verifier trusts, as a signed checkpoint would give it.
fn now(s: &Store) -> (u64, [u8; 32]) {
    (s.len() as u64, s.merkle_root())
}

#[test]
fn an_old_proof_is_refused_once_a_match_is_added() {
    let mut s = team("complete-stale");
    let filter = Filter::Gt("age".into(), json!(30));
    let old = s.prove_query("people", "age", &filter).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "gosika", br#"{"name":"Gosika","age":50}"#)
        .unwrap();
    let owner = s.owner_identity().public();
    let stale = old.verify(&owner, s.salt(), "people", "age", &filter, now(&s));
    assert!(stale.is_err());
    let fresh = s.prove_query("people", "age", &filter).unwrap();
    let ids = fresh
        .verify(&owner, s.salt(), "people", "age", &filter, now(&s))
        .unwrap();
    assert_eq!(ids.len(), 270);
}

#[test]
fn a_range_query_proves_every_match() {
    let s = team("complete-ok");
    let filter = Filter::Gt("age".into(), json!(30));
    let p = s.prove_query("people", "age", &filter).unwrap();
    let owner = s.owner_identity().public();
    let ids = p
        .verify(&owner, s.salt(), "people", "age", &filter, now(&s))
        .unwrap();
    assert_eq!(ids.len(), 269, "ages 31 to 299");
}

#[test]
fn a_hidden_match_or_another_signer_is_caught() {
    let s = team("complete-bad");
    let filter = Filter::Gt("age".into(), json!(30));
    let owner = s.owner_identity().public();
    let mut p = s.prove_query("people", "age", &filter).unwrap();
    let narrower = Filter::Gt("age".into(), json!(250));
    let q = s.prove_query("people", "age", &narrower).unwrap();
    // A proof made for a narrower range can't pass for the wider one.
    let mut swapped = p.clone();
    swapped.proof = q.proof;
    assert!(
        swapped
            .verify(&owner, s.salt(), "people", "age", &filter, now(&s))
            .is_err()
    );
    // Nor can a proof that hides part of the tree.
    swapped.proof = Proof::Hash(p.index);
    assert!(
        swapped
            .verify(&owner, s.salt(), "people", "age", &filter, now(&s))
            .is_err()
    );
    // Nor a different index root, or another owner's key.
    p.index[0] ^= 1;
    assert!(
        p.verify(&owner, s.salt(), "people", "age", &filter, now(&s))
            .is_err()
    );
    let other = team("complete-other").owner_identity().public();
    let p = s.prove_query("people", "age", &filter).unwrap();
    assert!(
        p.verify(&other, s.salt(), "people", "age", &filter, now(&s))
            .is_err()
    );
}

#[test]
fn no_proof_without_an_index() {
    let s = team("complete-none");
    let filter = Filter::Eq("name".into(), json!("Pooja 1"));
    assert!(s.prove_query("people", "name", &filter).is_none());
}

#[test]
fn strict_ranges_leave_out_the_bound_and_never_lose_a_large_number() {
    let mut s = open(tmp("complete-strict"), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    let big = 9_007_199_254_740_992_u64;
    for (key, age) in [("a", 30), ("b", 31), ("c", big), ("d", big + 1)] {
        let doc = format!(r#"{{"age":{age}}}"#);
        s.insert(&pooja, "people", key, doc.as_bytes()).unwrap();
    }
    s.create_index("people", "age").unwrap();
    let owner = s.owner_identity().public();
    let ids = |filter: Filter| {
        let p = s.prove_query("people", "age", &filter).unwrap();
        p.verify(&owner, s.salt(), "people", "age", &filter, now(&s))
            .unwrap()
    };
    assert_eq!(ids(Filter::Lt("age".into(), json!(31))).len(), 1);
    assert_eq!(ids(Filter::Gt("age".into(), json!(30))).len(), 3);
    // Both large numbers share one float, so the larger must still be there.
    assert!(ids(Filter::Gt("age".into(), json!(big))).contains(&3));
}

#[test]
fn names_that_join_to_the_same_text_do_not_share_a_proof() {
    let mut s = open(tmp("complete-names"), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "a|field=b", "k", br#"{"c":1}"#).unwrap();
    s.create_index("a|field=b", "c").unwrap();
    let filter = Filter::Eq("c".into(), json!(1));
    let p = s.prove_query("a|field=b", "c", &filter).unwrap();
    let owner = s.owner_identity().public();
    assert!(
        p.verify(&owner, s.salt(), "a|field=b", "c", &filter, now(&s))
            .is_ok()
    );
    assert!(
        p.verify(&owner, s.salt(), "a", "b|field=c", &filter, now(&s))
            .is_err()
    );
}

#[test]
fn a_proof_about_another_field_is_refused() {
    let s = team("complete-field");
    let height = Filter::Gt("height".into(), json!(100));
    assert!(s.prove_query("people", "age", &height).is_none());
    let age = Filter::Gt("age".into(), json!(30));
    let p = s.prove_query("people", "age", &age).unwrap();
    let owner = s.owner_identity().public();
    assert!(
        p.verify(&owner, s.salt(), "people", "age", &height, now(&s))
            .is_err()
    );
}
