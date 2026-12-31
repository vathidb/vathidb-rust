//! Write permissions: a limited signer writes only documents in the collections granted to it.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;
use vathidb::signing::Identity;
use vathidb::store::audit_file;

#[test]
fn a_limited_signer_writes_only_its_collections_and_it_lasts() {
    let path = tmp("grant-limits");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.insert(&pooja, "notes", "before", b"Pooja wrote this first")
        .unwrap();
    s.grant(&pooja.public_key(), &["orders"]).unwrap();
    s.insert(&pooja, "orders", "1", b"Pooja Gosika ordered tea")
        .unwrap();
    let refused = |r: Result<u64, VathiDbError>| matches!(r, Err(VathiDbError::NotPermitted(_)));
    assert!(refused(s.insert(&pooja, "people", "pooja", b"Pooja")));
    assert!(refused(s.put(&pooja, b"a plain record")));
    // The owner is never limited, and its records still go anywhere.
    s.insert(&owner, "people", "pooja", b"Pooja").unwrap();
    assert!(matches!(
        s.grant(&owner.public_key(), &["orders"]),
        Err(VathiDbError::NotPermitted(_))
    ));
    drop(s);

    let mut s = open(&path, PASSWORD).unwrap();
    assert_eq!(s.allowed_collections(&pooja.public_key(), 0), None);
    assert_eq!(
        s.allowed_collections(&pooja.public_key(), 99),
        Some(&["orders".to_string()][..])
    );
    assert!(refused(s.insert(&pooja, "people", "gosika", b"Gosika")));
    // A later grant replaces the earlier one.
    s.grant(&pooja.public_key(), &["orders", "notes"]).unwrap();
    s.insert(&pooja, "notes", "after", b"Pooja's later note")
        .unwrap();
    drop(s);
    assert!(open(&path, PASSWORD).unwrap().verify().is_ok());
    assert!(audit_file(&path).is_ok());
}

#[test]
fn a_grant_needs_a_trusted_signer_and_a_collection() {
    let path = tmp("grant-checks");
    let mut s = open(&path, PASSWORD).unwrap();
    let stranger = Identity::generate();
    assert!(matches!(
        s.grant(&stranger.public_key(), &["orders"]),
        Err(VathiDbError::UntrustedSigner(_))
    ));
    s.trust(&stranger.public()).unwrap();
    assert!(s.grant(&stranger.public_key(), &[]).is_err());
    assert!(s.grant(&stranger.public_key(), &[""]).is_err());
}

#[test]
fn a_grant_removed_from_the_file_fails_the_commit_check() {
    let path = tmp("grant-tamper");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.grant(&pooja.public_key(), &["orders"]).unwrap();
    s.insert(&pooja, "orders", "1", b"Pooja Gosika ordered tea")
        .unwrap();
    drop(s);
    // Flip a byte of the collection name inside the grant entry.
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.windows(6).position(|w| w == b"orders").unwrap();
    bytes[at] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(open(&path, PASSWORD).is_err());
}

#[test]
fn a_collection_name_never_reads_as_two() {
    let path = tmp("grant-names");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.grant(&pooja.public_key(), &["orders,people", "a+b"])
        .unwrap();
    drop(s);
    let mut s = open(&path, PASSWORD).unwrap();
    s.insert(&pooja, "orders,people", "1", b"Pooja").unwrap();
    for other in ["orders", "people", "a", "b"] {
        assert!(s.insert(&pooja, other, "1", b"Pooja").is_err(), "{other}");
    }
}

#[test]
fn grants_survive_a_rewrite_and_apply_in_a_batch() {
    let path = tmp("grant-rewrite");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.grant(&pooja.public_key(), &["orders"]).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let mixed = s.batch(|b| {
        b.insert(&pooja, "orders", "1", b"Pooja")?;
        b.insert(&pooja, "people", "1", b"Pooja")
    });
    assert!(matches!(mixed, Err(VathiDbError::NotPermitted(_))));
    assert_eq!(s.len(), 0, "nothing of a refused batch is kept");
    drop(s);
    let mut s = open(&path, PASSWORD).unwrap();
    assert!(s.insert(&pooja, "people", "1", b"Pooja").is_err());
    s.insert(&pooja, "orders", "1", b"Pooja").unwrap();
}
