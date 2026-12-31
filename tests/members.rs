//! Members: another person opens the database with their own ML-KEM member key.

mod common;

use common::{PASSWORD, two_records};
use vathidb::crypto::{MemberKey, MemberPublicKey};
use vathidb::{Store, VathiDbError};

fn as_member(path: &std::path::Path, key: &MemberKey) -> Result<Store, VathiDbError> {
    Store::options().open_with_member_key(path, key)
}

fn with_member(name: &str, key: &MemberKey) -> std::path::PathBuf {
    let path = two_records(name);
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.add_member(&key.public()).unwrap();
    assert_eq!(s.member_count(), 1);
    path
}

#[test]
fn a_member_opens_with_their_own_key_and_no_one_else_does() {
    let gosika = MemberKey::generate();
    let path = with_member("members-open", &gosika);
    let s = as_member(&path, &gosika).unwrap();
    assert_eq!(s.get(1).unwrap().as_slice(), b"second");
    assert!(as_member(&path, &MemberKey::generate()).is_err());
    // The owner's password still works beside it.
    assert!(common::open(&path, PASSWORD).is_ok());
}

#[test]
fn a_member_key_travels_as_text() {
    let gosika = MemberKey::generate();
    let public = MemberPublicKey::parse(&gosika.public().to_text()).unwrap();
    let path = two_records("members-text");
    common::open(&path, PASSWORD)
        .unwrap()
        .add_member(&public)
        .unwrap();
    let again = MemberKey::parse(&gosika.to_text()).unwrap();
    assert!(as_member(&path, &again).is_ok());
}

#[test]
fn removed_members_and_a_key_rotation_shut_members_out() {
    let gosika = MemberKey::generate();
    let path = with_member("members-removed", &gosika);
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.remove_members().unwrap();
    assert_eq!(s.member_count(), 0);
    drop(s);
    assert!(as_member(&path, &gosika).is_err());
    let path = with_member("members-rotated", &gosika);
    common::open(&path, PASSWORD)
        .unwrap()
        .rotate_keys(PASSWORD)
        .unwrap();
    assert!(as_member(&path, &gosika).is_err());
}

#[test]
fn a_database_holds_at_most_eight_ways_in() {
    let path = two_records("members-limit");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let mut added = 0;
    while s.add_member(&MemberKey::generate().public()).is_ok() {
        added += 1;
        assert!(added < 10, "no limit");
    }
    assert_eq!(s.key_slots().len(), 8);
}
