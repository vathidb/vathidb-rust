//! Key slots: changing the password, recovery keys, weak passwords and size padding.

mod common;

use common::log::{edit_entries, nth_of, read_entries};
use common::{PASSWORD, tmp, two_records};
use vathidb::store::SlotKind;
use vathidb::{KdfParams, RecoveryKey, Store, VathiDbError};

const NEW_PASSWORD: &[u8] = b"Mossy-kettle-Draft-97-quill";

#[test]
fn changing_the_password_locks_out_the_old_one() {
    let path = two_records("slots-passwd");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::Authentication)
    ));
    let s = common::open(&path, NEW_PASSWORD).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"second");
    // The old slot is gone from the file, not only superseded.
    let slots = read_entries(&path)
        .iter()
        .filter(|e| e["type"] == "key_slot")
        .count();
    assert_eq!(slots, 1);
}

#[test]
fn a_recovery_key_opens_the_database_and_can_reset_the_password() {
    let path = two_records("slots-recovery");
    let key = common::open(&path, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let text = key.to_text();
    let key = RecoveryKey::parse(&text).unwrap();
    let mut s = Store::options()
        .open_with_recovery_key(&path, &key)
        .unwrap();
    assert_eq!(*s.get(0).unwrap(), b"first");
    assert_eq!(s.key_slots(), vec![SlotKind::Password, SlotKind::Recovery]);
    s.change_password(NEW_PASSWORD).unwrap();
    assert!(common::open(&path, NEW_PASSWORD).is_ok());
    assert!(common::open(&path, PASSWORD).is_err());
    // The recovery key still works after the password changed.
    let reopened = Store::options().open_with_recovery_key(&path, &key);
    assert!(reopened.is_ok());
}

#[test]
fn a_wrong_recovery_key_or_a_missing_database_is_refused() {
    let path = two_records("slots-wrong-recovery");
    common::open(&path, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let wrong = RecoveryKey::generate();
    assert!(matches!(
        Store::options().open_with_recovery_key(&path, &wrong),
        Err(VathiDbError::Authentication)
    ));
    let missing = tmp("slots-missing");
    let result = Store::options().open_with_recovery_key(&missing, &wrong);
    assert!(result.is_err());
    assert!(!missing.exists());
}

#[test]
fn weak_passwords_cannot_create_or_replace() {
    let path = tmp("slots-weak");
    assert!(matches!(
        common::open(&path, b"password1234"),
        Err(VathiDbError::WeakPassword)
    ));
    assert!(!path.exists());
    let mut s = common::open(&path, PASSWORD).unwrap();
    assert!(matches!(
        s.change_password(b"short"),
        Err(VathiDbError::WeakPassword)
    ));
}

#[test]
fn tampering_with_a_key_slot_is_detected() {
    let path = two_records("slots-tamper");
    edit_entries(&path, |e| {
        let i = nth_of(e, "key_slot", 0);
        e[i]["kdf"]["iterations"] = 3.into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn record_sizes_are_padded() {
    let path = tmp("slots-padding");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"a").unwrap();
    s.put(&me, &[7u8; 200]).unwrap();
    let entries = read_entries(&path);
    let len = |n| {
        entries[nth_of(&entries, "record", n)]["ciphertext"]
            .as_str()
            .unwrap()
            .len()
    };
    assert_eq!(len(0), len(1));
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"a");
    assert_eq!(*s.get(1).unwrap(), [7u8; 200]);
}

/// Files from before key slots get one on their next write, and then open as before.
#[test]
fn old_files_get_a_key_slot_on_the_next_write() {
    let path = tmp("slots-v4");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let mut s = common::open(&path, b"fixture-pw").unwrap();
    let me = s.owner_identity();
    s.put(&me, b"after upgrade").unwrap();
    let init = &read_entries(&path)[0];
    assert_eq!(init["kdf"]["memory_kib"], KdfParams::default().memory_kib);
    let s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v4");
    assert_eq!(*s.get(1).unwrap(), b"after upgrade");
    assert_eq!(s.key_slots(), vec![SlotKind::Password]);
}
