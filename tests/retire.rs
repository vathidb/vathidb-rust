//! Retired signers: their earlier records still verify, later ones are refused.

mod common;

use common::log::{edit_entries, nth_of, read_entries};
use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;
use vathidb::signing::Identity;
use vathidb::store::audit_file;

#[test]
fn a_retired_signer_can_no_longer_write() {
    let path = tmp("retire-write");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.put(&pooja, b"signed by Pooja").unwrap();
    s.retire_signer(&pooja.public_key()).unwrap();
    assert!(s.is_retired(&pooja.public_key()));
    assert!(matches!(
        s.put(&pooja, b"too late"),
        Err(VathiDbError::RetiredSigner(_))
    ));
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert!(s.is_retired(&pooja.public_key()));
    assert_eq!(*s.get(0).unwrap(), b"signed by Pooja");
    s.verify().unwrap();
    assert_eq!(audit_file(&path).unwrap().hashes.len(), 1);
}

#[test]
fn the_old_owner_can_be_retired_after_a_rotation() {
    let path = tmp("retire-owner");
    let mut s = open(&path, PASSWORD).unwrap();
    let old = s.owner_identity();
    s.put(&old, b"first").unwrap();
    assert!(matches!(
        s.retire_signer(&old.public_key()),
        Err(VathiDbError::OwnerCannotRetire)
    ));
    s.rotate_keys(PASSWORD).unwrap();
    s.retire_signer(&old.public_key()).unwrap();
    let new = s.owner_identity();
    s.put(&new, b"second").unwrap();
    assert!(s.put(&old, b"third").is_err());
    drop(s);
    assert_eq!(open(&path, PASSWORD).unwrap().len(), 2);
}

#[test]
fn an_unknown_signer_cannot_be_retired() {
    let path = tmp("retire-unknown");
    let mut s = open(&path, PASSWORD).unwrap();
    let stranger = Identity::generate();
    assert!(matches!(
        s.retire_signer(&stranger.public_key()),
        Err(VathiDbError::UntrustedSigner(_))
    ));
}

#[test]
fn a_record_after_the_retirement_is_refused_on_open_and_audit() {
    let path = tmp("retire-moved");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.put(&pooja, b"one").unwrap();
    s.put(&pooja, b"two").unwrap();
    s.retire_signer(&pooja.public_key()).unwrap();
    drop(s);
    // Moving the retirement back over a record the signer made must not pass.
    edit_entries(&path, |entries| {
        let i = nth_of(entries, "signer_retired", 0);
        entries[i]["until"] = 1.into();
    });
    assert!(open(&path, PASSWORD).is_err());
    assert!(matches!(
        audit_file(&path),
        Err(VathiDbError::RetiredSigner(_))
    ));
    assert_eq!(
        read_entries(&path)
            .iter()
            .filter(|e| e["type"] == "signer_retired")
            .count(),
        1
    );
}
