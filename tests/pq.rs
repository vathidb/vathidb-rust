//! Hybrid Ed25519 + ML-DSA signatures through the store.

mod common;

use common::log::{nth_of, read_entries};
use common::{PASSWORD, tmp};
use vathidb::VathiDbError;
use vathidb::signing::Identity;

#[test]
fn new_records_carry_both_signatures_and_reopen() {
    let path = tmp("pq-new");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"quantum safe").unwrap();
    let entries = read_entries(&path);
    let r = &entries[nth_of(&entries, "record", 0)];
    // New databases sign at the high level: ML-DSA-87 signatures are 4,627 bytes.
    assert_eq!(r["pq_signature"].as_str().unwrap().len(), 4627 * 2);
    let pq_entry = &entries[nth_of(&entries, "pq_signer", 0)];
    assert_eq!(pq_entry["since"], 0);
    assert_eq!(
        *common::open(&path, PASSWORD).unwrap().get(0).unwrap(),
        b"quantum safe"
    );
}

#[test]
fn a_second_signer_is_trusted_with_both_keys() {
    let path = tmp("pq-second");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.put(&pooja, b"from pooja").unwrap();
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"from pooja");
}

#[test]
fn a_wrong_length_ml_dsa_key_is_refused() {
    let mut s = common::open(tmp("pq-badkey"), PASSWORD).unwrap();
    let mut pooja = Identity::generate().public();
    pooja.ml_dsa.truncate(100);
    assert!(matches!(s.trust(&pooja), Err(VathiDbError::InvalidKey(_))));
}

/// `tests/fixtures/v3.log` was written before hybrid signing (format version 3).
#[test]
fn version_3_files_upgrade_and_new_records_are_hybrid_signed() {
    let path = tmp("pq-v3");
    std::fs::copy("tests/fixtures/v3.log", &path).unwrap();
    let mut s = common::open(&path, b"fixture-pw").unwrap();
    let me = s.owner_identity();
    s.put(&me, b"after upgrade").unwrap();
    let entries = read_entries(&path);
    assert_eq!(entries[0]["version"], vathidb::store::FORMAT_VERSION);
    assert!(
        entries[nth_of(&entries, "record", 0)]
            .get("pq_signature")
            .is_none()
    );
    assert!(entries[nth_of(&entries, "record", 1)]["pq_signature"].is_string());
    assert_eq!(entries[nth_of(&entries, "pq_signer", 0)]["since"], 1);
    let s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v3");
    assert_eq!(*s.get(1).unwrap(), b"after upgrade");
}

#[test]
fn stripping_an_ml_dsa_signature_from_the_file_is_detected() {
    let path = tmp("pq-strip");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"x").unwrap();
    common::log::edit_entries(&path, |e| {
        let i = nth_of(e, "record", 0);
        e[i].as_object_mut().unwrap().remove("pq_signature");
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

/// `tests/fixtures/v4.log` was written by the first hybrid-signing release (format version 4).
#[test]
fn version_4_files_open() {
    let path = tmp("pq-v4");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let s = common::open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v4");
}
