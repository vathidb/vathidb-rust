//! Key epochs: rotated keys read old records, and an old root reads nothing newer.

mod common;

use common::log::read_entries;
use common::{PASSWORD, open, tmp};
use serde_json::Value;
use vathidb::chain::Record;
use vathidb::crypto::{Keys, decrypt_layered};
use vathidb::store::{SlotKind, audit_file};
use vathidb::{FileAnchor, KdfParams, Store, VathiDbError};

const NEW_PASSWORD: &[u8] = b"Pooja-Gosika-new-pass-77";

fn record_entries(path: &std::path::Path) -> Vec<Value> {
    read_entries(path)
        .into_iter()
        .filter(|e| e["type"] == "record")
        .map(|mut e| {
            e.as_object_mut().unwrap().remove("type");
            e
        })
        .collect()
}

/// Try to read record `id` with keys derived from `password` as files before key slots did.
fn readable_with_old_root(
    path: &std::path::Path,
    init: &Value,
    password: &[u8],
    id: usize,
) -> bool {
    let salt = hex::decode(init["salt"].as_str().unwrap()).unwrap();
    let kdf: KdfParams = serde_json::from_value(init["kdf"].clone()).unwrap();
    let keys = Keys::derive(password, &salt, &kdf).unwrap();
    let r: Record = serde_json::from_value(record_entries(path)[id].clone()).unwrap();
    let ct = hex::decode(&r.ciphertext).unwrap();
    let aad = Record::aad(r.name(), &salt, id as u64);
    decrypt_layered(&keys.record_key(&aad).unwrap(), &ct, &aad).is_ok()
}

#[test]
fn the_first_write_to_an_upgraded_file_does_not_use_the_old_password_keys() {
    let path = tmp("epoch-v4-first-write");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let old_init = read_entries(&path)[0].clone();
    let mut s = open(&path, b"fixture-pw").unwrap();
    let me = s.owner_identity();
    s.put(&me, b"first secret from Pooja").unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    s.put(&me, b"second secret from Pooja").unwrap();
    drop(s);
    let s = open(&path, NEW_PASSWORD).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"first secret from Pooja");
    assert!(!readable_with_old_root(&path, &old_init, b"fixture-pw", 1));
    assert!(!readable_with_old_root(&path, &old_init, b"fixture-pw", 2));
}

#[test]
fn the_first_batch_to_an_upgraded_file_does_not_use_the_old_password_keys() {
    let path = tmp("epoch-v4-first-batch");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let old_init = read_entries(&path)[0].clone();
    let mut s = open(&path, b"fixture-pw").unwrap();
    let me = s.owner_identity();
    s.batch(|b| b.put(&me, b"batched secret from Pooja"))
        .unwrap();
    drop(s);
    let s = open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(1).unwrap(), b"batched secret from Pooja");
    assert!(!readable_with_old_root(&path, &old_init, b"fixture-pw", 1));
}

#[test]
fn old_password_does_not_decrypt_records_written_after_a_password_change() {
    let path = tmp("epoch-v4");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let old_init = read_entries(&path)[0].clone();
    let mut s = open(&path, b"fixture-pw").unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"secret from Pooja").unwrap();
    drop(s);
    let s = open(&path, NEW_PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v4");
    assert_eq!(*s.get(1).unwrap(), b"secret from Pooja");
    assert!(!readable_with_old_root(&path, &old_init, b"fixture-pw", 1));
    assert!(matches!(
        open(&path, b"fixture-pw"),
        Err(VathiDbError::Authentication)
    ));
}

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

#[test]
fn slh_dsa_and_the_high_level_turned_on_first_in_an_upgraded_file_reach_the_new_owner() {
    use vathidb::signing::Level;
    for slh in [true, false] {
        let path = tmp(&format!("epoch-v4-strength-{slh}"));
        std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
        let mut s = open(&path, b"fixture-pw").unwrap();
        let me = s.owner_identity();
        match slh {
            true => s.enable_slh(&me).unwrap(),
            false => s.upgrade_signer(&me.at_level(Level::High)).unwrap(),
        }
        drop(s);
        let mut s = open(&path, b"fixture-pw").unwrap();
        let me = s.owner_identity();
        s.put(&me, b"Pooja Gosika").unwrap();
        let owner = s.owner_identity().public_key();
        match slh {
            true => assert!(s.slh_enabled(&owner)),
            false => assert_eq!(s.signer_level(&owner), Some(Level::High)),
        }
    }
}
