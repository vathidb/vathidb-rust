//! A shred's mark is written before the keyring changes: an old keyring is refused even if the
//! new one never got into place, and a staged new keyring is put in place on the next read.

mod common;

use std::fs;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;

#[test]
fn a_crash_after_the_mark_keeps_the_subject_shredded() {
    let path = tmp("shred-order-crash");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let id = s.put_for("pooja", &owner, b"Pooja Gosika").unwrap();
    let keyring = s.keyring_path();
    let staged = format!("{}.next", keyring.display());
    let old = fs::read(&keyring).unwrap();
    assert!(s.shred("pooja").unwrap());
    let new = fs::read(&keyring).unwrap();
    drop(s);
    // The state a crash leaves after the mark but before the new keyring replaced the old one.
    fs::write(&staged, &new).unwrap();
    fs::write(&keyring, &old).unwrap();
    let s = open(&path, PASSWORD).unwrap();
    assert!(matches!(
        s.get_for("pooja", id),
        Err(VathiDbError::Shredded(_))
    ));
    assert!(!s.has_subject("pooja").unwrap());
    assert_eq!(
        fs::read(&keyring).unwrap(),
        new,
        "the staged keyring is put in place"
    );
    drop(s);
    // Without the staged file, the old keyring is refused rather than reviving the subject.
    fs::write(&staged, b"").unwrap();
    fs::write(&keyring, &old).unwrap();
    let s = open(&path, PASSWORD).unwrap();
    assert!(matches!(
        s.get_for("pooja", id),
        Err(VathiDbError::KeyringOutdated)
    ));
}

#[test]
fn no_copy_of_the_keys_stays_in_the_staged_file() {
    let path = tmp("shred-order-staged");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    s.put_for("pooja", &owner, b"Pooja").unwrap();
    let staged = format!("{}.next", s.keyring_path().display());
    assert_eq!(fs::read(&staged).unwrap().len(), 0);
}
