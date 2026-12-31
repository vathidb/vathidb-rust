//! SLH-DSA: an optional third, hash-based signature on records.

mod common;

use common::log::{edit_entries, nth_of, read_entries};
use common::{PASSWORD, tmp, two_records};
use vathidb::VathiDbError;
use vathidb::signing::Identity;
use vathidb::store::FORMAT_VERSION;

#[test]
fn records_after_enabling_carry_a_valid_slh_signature() {
    let path = two_records("slh-enable");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.enable_slh(&pooja).unwrap();
    assert!(s.slh_enabled(&pooja.public_key()));
    s.put(&pooja, b"from Pooja").unwrap();

    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(2).unwrap(), b"from Pooja");
    let entries = read_entries(&path);
    let records: Vec<_> = entries.iter().filter(|e| e["type"] == "record").collect();
    assert!(records[1].get("slh_signature").is_none());
    assert!(records[2]["slh_signature"].is_string());
    assert_eq!(entries[0]["version"], FORMAT_VERSION);
}

#[test]
fn a_missing_or_changed_slh_signature_is_rejected() {
    let path = two_records("slh-tamper");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.enable_slh(&pooja).unwrap();
    s.put(&pooja, b"signed three ways").unwrap();
    let saved = std::fs::read(&path).unwrap();

    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 2);
        e[i].as_object_mut().unwrap().remove("slh_signature");
    });
    assert!(common::open(&path, PASSWORD).is_err());

    std::fs::write(&path, &saved).unwrap();
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 2);
        let sig = e[i]["slh_signature"].as_str().unwrap().to_string();
        let flipped = if sig.starts_with('0') { "1" } else { "0" };
        e[i]["slh_signature"] = format!("{flipped}{}", &sig[1..]).into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn only_trusted_signers_get_an_slh_key() {
    let mut s = common::open(tmp("slh-untrusted"), PASSWORD).unwrap();
    let stranger = Identity::generate();
    assert!(matches!(
        s.enable_slh(&stranger),
        Err(VathiDbError::UntrustedSigner(_))
    ));
    assert!(matches!(
        s.add_slh_key(&s.owner_identity().public_key(), &[0; 5]),
        Err(VathiDbError::InvalidKey(_))
    ));
}

/// `tests/fixtures/v6.log` was written by the release before SLH-DSA (format version 6).
#[test]
fn version_6_files_open_and_upgrade_on_write() {
    let path = tmp("slh-v6");
    std::fs::copy("tests/fixtures/v6.log", &path).unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v6");
    let pooja = s.owner_identity();
    s.put(&pooja, b"after upgrade").unwrap();
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"after upgrade");
    assert_eq!(read_entries(&path)[0]["version"], FORMAT_VERSION);
}
