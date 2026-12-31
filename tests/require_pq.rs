//! Requiring post-quantum signatures: files with records signed by Ed25519 alone are refused.

mod common;

use common::{PASSWORD, tmp};
use vathidb::{Store, VathiDbError};

const FIXTURE_PASSWORD: &[u8] = b"fixture-pw";

fn open_requiring(path: &std::path::Path, password: &[u8]) -> Result<Store, VathiDbError> {
    Store::options()
        .require_post_quantum(true)
        .open(path, password)
}

#[test]
fn a_new_database_writes_and_reopens_when_post_quantum_is_required() {
    let path = tmp("require-pq-new");
    let mut s = open_requiring(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.batch(|b| b.put(&pooja, b"sealed").map(drop)).unwrap();
    drop(s);
    assert_eq!(open_requiring(&path, PASSWORD).unwrap().len(), 2);
}

#[test]
fn older_files_without_post_quantum_signatures_are_refused_only_when_required() {
    for fixture in ["v1.json", "v2.json", "v3.log"] {
        let path = tmp(&format!("require-pq-{fixture}"));
        std::fs::copy(format!("tests/fixtures/{fixture}"), &path).unwrap();
        let old = common::open(&path, FIXTURE_PASSWORD).unwrap();
        assert!(!old.requires_post_quantum(), "{fixture} opens by default");
        drop(old);
        let err = open_requiring(&path, FIXTURE_PASSWORD).err();
        assert!(
            matches!(err, Some(VathiDbError::NotPostQuantum(_))),
            "{fixture}: {err:?}"
        );
    }
}

#[test]
fn new_databases_require_post_quantum_by_default() {
    let path = tmp("require-pq-default");
    let mut s = common::open(&path, PASSWORD).unwrap();
    assert!(s.requires_post_quantum(), "an empty database");
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    assert!(
        common::open(&path, PASSWORD)
            .unwrap()
            .requires_post_quantum()
    );
    let off = Store::options()
        .require_post_quantum(false)
        .open(&path, PASSWORD);
    assert!(!off.unwrap().requires_post_quantum(), "can be turned off");
}

#[test]
fn an_old_database_stays_optional_after_new_writes() {
    let path = tmp("require-pq-old-write");
    std::fs::copy("tests/fixtures/v3.log", &path).unwrap();
    let mut s = common::open(&path, FIXTURE_PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    assert!(
        !common::open(&path, FIXTURE_PASSWORD)
            .unwrap()
            .requires_post_quantum()
    );
}
