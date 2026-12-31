//! Argon2id settings: stored per database, authenticated and bounded.

mod common;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, tmp, two_records};
use vathidb::{KdfParams, Store, VathiDbError};

fn stronger() -> KdfParams {
    KdfParams {
        memory_kib: 32 * 1024,
        iterations: 3,
        parallelism: 2,
    }
}

#[test]
fn new_store_uses_and_records_default_settings() {
    let path = tmp("kdf-default");
    let mut s = Store::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"x").unwrap();
    assert_eq!(s.kdf(), KdfParams::default());
    let init = &read_entries(&path)[0];
    assert_eq!(init["type"], "init");
    assert_eq!(init["version"], vathidb::store::FORMAT_VERSION);
    assert_eq!(init["kdf"]["memory_kib"], 262144);
    assert_eq!(init["kdf"]["iterations"], 3);
    assert_eq!(init["kdf"]["parallelism"], 4);
}

#[test]
fn stronger_settings_are_kept_across_opens() {
    let path = tmp("kdf-strong");
    let mut s = Store::options()
        .kdf(stronger())
        .open(&path, PASSWORD)
        .unwrap();
    let me = s.owner_identity();
    s.put(&me, b"x").unwrap();
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.kdf(), stronger());
    assert_eq!(*s.get(0).unwrap(), b"x");
}

#[test]
fn weaker_than_minimum_cannot_be_created() {
    let weak = KdfParams {
        memory_kib: 1024,
        ..Default::default()
    };
    let result = Store::options().kdf(weak).open(tmp("kdf-weak"), PASSWORD);
    assert!(matches!(result, Err(VathiDbError::InvalidKdf(_))));
}

#[test]
fn downgrading_settings_in_the_file_is_detected() {
    let path = tmp("kdf-downgrade");
    let mut s = Store::options()
        .kdf(stronger())
        .open(&path, PASSWORD)
        .unwrap();
    let me = s.owner_identity();
    s.put(&me, b"x").unwrap();
    edit_entries(&path, |e| e[0]["kdf"]["iterations"] = 2.into());
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::Authentication)
    ));
}

#[test]
fn abusive_settings_are_rejected_before_any_work() {
    let path = two_records("kdf-abuse");
    edit_entries(&path, |e| e[0]["kdf"]["memory_kib"] = u32::MAX.into());
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::InvalidKdf(_))
    ));
}
