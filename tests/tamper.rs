//! Attacks on the file: every one must make `Store::open` fail.

mod common;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, two_records};
use serde_json::json;
use vathidb::VathiDbError;
use vathidb::chain::{GENESIS, Record};
use vathidb::signing::Identity;

#[test]
fn ciphertext_tampering_is_detected() {
    let path = two_records("tamper");
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 0);
        let ct = e[i]["ciphertext"].as_str().unwrap().to_string();
        let last = if ct.ends_with('0') { "1" } else { "0" };
        e[i]["ciphertext"] = format!("{}{last}", &ct[..ct.len() - 1]).into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

// The attack trusted signers fix: replace a record with one re-signed by the attacker's own key.
#[test]
fn attacker_resigned_record_is_rejected() {
    let path = two_records("resign");
    let attacker = Identity::generate();
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 0);
        let ct = e[i]["ciphertext"].as_str().unwrap().to_string();
        let db = hex::decode(e[i]["db"].as_str().unwrap()).unwrap();
        let forged = Record::new_signed(&attacker, vathidb::Labels::Current, &db, 0, GENESIS, ct);
        let mut forged = serde_json::to_value(forged).unwrap();
        forged["type"] = "record".into();
        e[i] = forged;
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn adding_a_signer_without_the_password_is_rejected() {
    let path = two_records("add-signer");
    let attacker = hex::encode(Identity::generate().public_key());
    edit_entries(&path, |e| {
        let i = nth_of(e, "commit", 0);
        e.insert(i, json!({ "type": "signer", "public_key": attacker }));
    });
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::Authentication)
    ));
}

#[test]
fn removing_a_committed_record_is_detected() {
    let path = two_records("drop-record");
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 1);
        e.remove(i);
    });
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::Authentication)
    ));
}

#[test]
fn unknown_format_version_is_rejected() {
    let path = two_records("version");
    edit_entries(&path, |e| e[0]["version"] = 99.into());
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::UnsupportedFormat(99))
    ));
}
