//! Argon2id settings: stored per database, authenticated, bounded, and backward compatible.

mod common;

use std::path::Path;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, tmp, two_records};
use serde_json::Value;
use vathidb::{KdfParams, Store, VathiDbError};

fn stronger() -> KdfParams {
    KdfParams {
        memory_kib: 32 * 1024,
        iterations: 3,
        parallelism: 2,
    }
}

/// Edit a legacy JSON file in place.
fn edit_json(path: &Path, change: impl FnOnce(&mut Value)) {
    let mut json: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    change(&mut json);
    std::fs::write(path, json.to_string()).unwrap();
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

#[test]
fn version_2_without_settings_is_rejected() {
    let path = tmp("kdf-missing");
    std::fs::copy("tests/fixtures/v2.json", &path).unwrap();
    edit_json(&path, |j| {
        j.as_object_mut().unwrap().remove("kdf");
    });
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::InvalidKdf(_))
    ));
}

/// `tests/fixtures/v1.json` was written by the previous release (format version 1).
#[test]
fn version_1_files_still_open_and_upgrade_on_write() {
    let path = tmp("kdf-v1");
    std::fs::copy("tests/fixtures/v1.json", &path).unwrap();
    let mut s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v1");
    let me = s.owner_identity();
    s.put(&me, b"after upgrade").unwrap();
    let s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(
        read_entries(&path)[0]["version"],
        vathidb::store::FORMAT_VERSION
    );
}

/// `tests/fixtures/v2.json` was written by the release before the log (format version 2).
#[test]
fn version_2_files_still_open_and_upgrade_on_write() {
    let path = tmp("kdf-v2");
    std::fs::copy("tests/fixtures/v2.json", &path).unwrap();
    let mut s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v2");
    let me = s.owner_identity();
    s.put(&me, b"after upgrade").unwrap();
    let s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(1).unwrap(), b"after upgrade");
    assert_eq!(
        read_entries(&path)[0]["version"],
        vathidb::store::FORMAT_VERSION
    );
}

/// `tests/fixtures/v3.log` was written by the first log-format release (format version 3).
#[test]
fn version_3_log_files_open() {
    let path = tmp("kdf-v3");
    std::fs::copy("tests/fixtures/v3.log", &path).unwrap();
    let s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v3");
}
