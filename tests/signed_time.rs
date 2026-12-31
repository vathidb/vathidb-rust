//! Signed times: records carry when they were written, signed, and never going backwards.

mod common;

use common::log::edit_entries;
use common::{PASSWORD, tmp};
use serde_json::Value;
use vathidb::VathiDbError;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A store with three records, the last written after a pause; returns the time between.
fn three(name: &str) -> (std::path::PathBuf, u64) {
    let path = tmp(name);
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.put(&pooja, b"Pooja").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let middle = now();
    std::thread::sleep(std::time::Duration::from_millis(5));
    s.put(&pooja, b"Pooja, later").unwrap();
    (path, middle)
}

#[test]
fn records_carry_their_time_and_ranges_find_them() {
    let start = now();
    let (path, middle) = three("time-ranges");
    let s = common::open(&path, PASSWORD).unwrap();
    let t0 = s.time_of(0).unwrap();
    assert!(t0 >= start && t0 <= s.time_of(1).unwrap());
    assert_eq!(s.between(0, middle), 0..2);
    assert_eq!(s.between(middle, u64::MAX), 2..3);
    assert_eq!(s.between(u64::MAX - 1, 5), 3..3);
    assert_eq!(s.as_of_time(middle).unwrap().len(), 2);
    assert_eq!(s.time_of(9), None);
}

fn refused(path: &std::path::Path) {
    let err = common::open(path, PASSWORD)
        .err()
        .expect("changed time accepted");
    assert!(
        matches!(
            err,
            VathiDbError::BadSignature(_)
                | VathiDbError::BrokenChain(_)
                | VathiDbError::Authentication
        ),
        "{err}"
    );
}

#[test]
fn a_changed_time_breaks_the_signature() {
    let (path, _) = three("time-changed");
    edit_entries(&path, |entries| {
        let r = entries.iter_mut().rfind(|e| e["type"] == "record").unwrap();
        r["time"] = Value::from(r["time"].as_u64().unwrap() + 1);
    });
    assert!(vathidb::store::audit_file(&path).is_err());
    refused(&path);
}

#[test]
fn a_removed_time_is_refused() {
    let (path, _) = three("time-removed");
    edit_entries(&path, |entries| {
        let r = entries.iter_mut().rfind(|e| e["type"] == "record").unwrap();
        r.as_object_mut().unwrap().remove("time");
    });
    assert!(vathidb::store::audit_file(&path).is_err());
    refused(&path);
}

#[test]
fn time_never_goes_backwards() {
    use vathidb::chain::{Body, GENESIS, Record};
    use vathidb::signing::Identity;
    let pooja = Identity::generate();
    let (db, labels) = ([1u8; 16], vathidb::Labels::Current);
    let body = |t| Body {
        ciphertext: "00".into(),
        cipher: vathidb::crypto::LAYERED_SIV.into(),
        time: Some(t),
    };
    let a = Record::new_ed25519(&pooja, labels, &db, 0, GENESIS, body(10));
    let b = Record::new_ed25519(&pooja, labels, &db, 1, a.hash(), body(9));
    let msg = String::from_utf8(a.signed_message()).unwrap();
    assert!(msg.contains("|time=10|"), "{msg}");
    assert!(vathidb::store::check_times(std::slice::from_ref(&a)).is_ok());
    assert!(vathidb::store::check_times(&[a, b]).is_err());
}
