//! Key epochs: rotated keys read old records, and an old root reads nothing newer.

mod common;

use common::log::read_entries;
use common::{PASSWORD, open, tmp};
use vathidb::store::{SlotKind, audit_file};
use vathidb::{FileAnchor, KdfParams, Store, VathiDbError};

#[test]
fn rotated_keys_read_every_epoch_and_pass_the_audit() {
    let path = tmp("epoch-rotate");
    let mut s = open(&path, PASSWORD).unwrap();
    let first_owner = s.owner_identity();
    s.put(&first_owner, b"before").unwrap();
    assert!(s.rotate_keys(PASSWORD).unwrap().is_none());
    let second_owner = s.owner_identity();
    assert_ne!(first_owner.public_key(), second_owner.public_key());
    s.put(&second_owner, b"between").unwrap();
    // After a rotation the old owner is retired, so the old keys can't add records.
    let refused = s.put(&first_owner, b"old owner after rotation");
    assert!(matches!(
        refused,
        Err(vathidb::VathiDbError::RetiredSigner(_))
    ));
    s.rotate_keys(PASSWORD).unwrap();
    let third = s.owner_identity();
    s.put(&third, b"after").unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    let all: Vec<_> = (0..3).map(|i| s.get(i).unwrap().to_vec()).collect();
    assert_eq!(all[0], b"before");
    assert_eq!(all[1], b"between");
    assert_eq!(all[2], b"after");
    s.verify().unwrap();
    assert_eq!(audit_file(&path).unwrap().hashes.len(), 3);
    let epochs = read_entries(&path)
        .iter()
        .filter(|e| e["type"] == "key_epoch")
        .count();
    assert_eq!(epochs, 2);
}

#[test]
fn rotation_replaces_the_recovery_key_and_checks_the_password() {
    let path = tmp("epoch-recovery");
    let mut s = open(&path, PASSWORD).unwrap();
    let old_key = s.add_recovery_key().unwrap();
    assert!(matches!(
        s.rotate_keys(b"not the password at all"),
        Err(VathiDbError::Authentication)
    ));
    let new_key = s.rotate_keys(PASSWORD).unwrap().unwrap();
    assert_eq!(s.key_slots(), vec![SlotKind::Password, SlotKind::Recovery]);
    drop(s);
    assert!(
        Store::options()
            .open_with_recovery_key(&path, &old_key)
            .is_err()
    );
    Store::options()
        .open_with_recovery_key(&path, &new_key)
        .unwrap();
}

#[test]
fn the_anchor_survives_a_rotation() {
    let path = tmp("epoch-anchor");
    let anchor_dir = tmp("epoch-anchor-dir");
    let _ = std::fs::remove_dir_all(&anchor_dir);
    let opts = || {
        Store::options()
            .kdf(KdfParams::MINIMUM)
            .anchor(FileAnchor::new(&anchor_dir))
    };
    let mut s = opts().open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"one").unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"two").unwrap();
    drop(s);
    let s = opts().open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"two");
}

#[test]
fn a_reordered_epoch_is_refused() {
    let path = tmp("epoch-tamper");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"one").unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    drop(s);
    common::log::edit_entries(&path, |entries| {
        let i = common::log::nth_of(entries, "key_epoch", 0);
        entries[i]["since"] = 0.into();
    });
    assert!(open(&path, PASSWORD).is_err());
}
