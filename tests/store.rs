//! Normal use: writing, reading, passwords and signers.

mod common;

use common::{PASSWORD, tmp, two_records};
use vathidb::VathiDbError;
use vathidb::signing::Identity;

#[test]
fn put_get_reopen() {
    let s = common::open(two_records("reopen"), PASSWORD).unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(*s.get(0).unwrap(), b"first");
    assert_eq!(*s.get(1).unwrap(), b"second");
}

#[test]
fn wrong_password_is_rejected() {
    let result = common::open(two_records("wrongpw"), b"nope");
    assert!(matches!(result, Err(VathiDbError::Authentication)));
}

#[test]
fn owner_identity_is_stable() {
    let path = two_records("owner");
    let a = common::open(&path, PASSWORD).unwrap().owner_identity();
    let b = common::open(&path, PASSWORD).unwrap().owner_identity();
    assert_eq!(a.public_key(), b.public_key());
}

#[test]
fn untrusted_signer_cannot_write() {
    let mut s = common::open(tmp("untrusted"), PASSWORD).unwrap();
    let result = s.put(&Identity::generate(), b"x");
    assert!(matches!(result, Err(VathiDbError::UntrustedSigner(_))));
}

#[test]
fn trusted_second_signer_can_write() {
    let path = tmp("second-signer");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.put(&pooja, b"from pooja").unwrap();
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"from pooja");
}

// Two programs with the same database open: the later write must not erase the earlier one.
#[test]
fn a_stale_writer_cannot_erase_another_writers_commit() {
    let path = tmp("two-writers");
    let mut a = common::open(&path, PASSWORD).unwrap();
    let me = a.owner_identity();
    a.put(&me, b"from a").unwrap();
    let mut b = common::open(&path, PASSWORD).unwrap();
    b.put(&me, b"from b").unwrap();
    assert!(matches!(a.put(&me, b"stale"), Err(VathiDbError::Conflict)));
    assert_eq!(a.len(), 1);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(*s.get(1).unwrap(), b"from b");
}

// Writing a new file goes through a temp file, which must never be another file of the user's.
#[test]
fn writing_leaves_a_same_named_tmp_file_alone() {
    let path = tmp("neighbour");
    let other = path.with_extension("tmp");
    std::fs::write(&other, b"user data").unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"x").unwrap();
    assert_eq!(std::fs::read(&other).unwrap(), b"user data");
}
