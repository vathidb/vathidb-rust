//! Format version 7 is locked down: `tests/fixtures/v7.log` must keep opening, verifying and accepting writes.

mod common;

use std::path::PathBuf;

use common::log::read_entries;
use common::{PASSWORD, tmp};
use vathidb::signing::Identity;
use vathidb::store::audit_file;

const FIXTURE: &str = "tests/fixtures/v7.log";
const RECORDS: [&[u8]; 2] = [b"made by format v7", b"second record from Pooja"];
const DOCS: [(&str, &[u8]); 2] = [
    ("pooja", b"{\"name\":\"Pooja Gosika\"}"),
    ("pooja-g", b"{\"name\":\"Pooja\",\"role\":\"signer\"}"),
];

/// The extra trusted signer in the fixture, rebuilt from a fixed seed.
fn signer() -> Identity {
    Identity::from_bytes(&[7; 32])
}

/// A private copy of the fixture, so tests never change the committed file.
fn copy(name: &str) -> PathBuf {
    let path = tmp(name);
    std::fs::copy(FIXTURE, &path).unwrap();
    path
}

/// Rebuild the fixture with the current code: `cargo test --test format_v7 -- --ignored`.
#[test]
#[ignore]
fn generate_v7_fixture() {
    let path = tmp("v7-generate");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.enable_slh(&pooja).unwrap();
    s.trust(&signer().public()).unwrap();
    s.put(&pooja, RECORDS[0]).unwrap();
    s.put(&signer(), RECORDS[1]).unwrap();
    s.insert(&pooja, "users", DOCS[0].0, b"{}").unwrap();
    s.update(&pooja, "users", DOCS[0].0, DOCS[0].1).unwrap();
    s.insert(&signer(), "users", DOCS[1].0, DOCS[1].1).unwrap();
    s.insert(&pooja, "drafts", "old", b"gone").unwrap();
    s.delete(&pooja, "drafts", "old").unwrap();
    drop(s);
    std::fs::copy(&path, FIXTURE).unwrap();
}

#[test]
fn version_7_file_opens_with_the_same_contents() {
    let s = common::open(copy("v7-open"), PASSWORD).unwrap();
    assert_eq!(s.len(), 7);
    for (id, data) in RECORDS.iter().enumerate() {
        assert_eq!(*s.get(id as u64).unwrap(), *data);
    }
    assert_eq!(s.collections(), ["users"]);
    assert_eq!(s.keys("users"), ["pooja", "pooja-g"]);
    for (key, body) in DOCS {
        assert_eq!(*s.get_doc("users", key).unwrap(), body);
    }
    assert_eq!(s.history("drafts", "old").len(), 2);
    assert!(s.is_trusted(&signer().public_key()));
    assert!(s.slh_enabled(&s.owner_identity().public_key()));
    s.verify().unwrap();
}

#[test]
fn version_7_file_is_unchanged_and_carries_slh_signatures() {
    let entries = read_entries(FIXTURE.as_ref());
    assert_eq!(entries[0]["version"], 7);
    let records: Vec<_> = entries.iter().filter(|e| e["type"] == "record").collect();
    assert!(records[0]["slh_signature"].is_string());
    assert!(records[1].get("slh_signature").is_none());
    let audit = audit_file(FIXTURE.as_ref()).unwrap();
    assert_eq!(audit.hashes.len(), 7);
    assert_eq!(audit.signers.len(), 2);
}

#[test]
fn version_7_file_accepts_new_writes() {
    let path = copy("v7-write");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"written after v7").unwrap();
    s.update(&signer(), "users", "pooja-g", b"{}").unwrap();
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(7).unwrap(), b"written after v7");
    assert_eq!(*s.get_doc("users", "pooja-g").unwrap(), b"{}");
    s.verify().unwrap();
    assert_eq!(audit_file(&path).unwrap().hashes.len(), 9);
    // The first write upgrades the file to the current format, with checked frame headers.
    assert!(std::fs::read(&path).unwrap().starts_with(b"VATHILG2"));
    assert_eq!(read_entries(&path)[0]["version"], 8);
}

#[test]
fn rewriting_a_version_7_file_gives_it_checked_frame_headers() {
    let path = copy("v7-rewrite");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.change_password(b"Pooja-Gosika-new-pass-77").unwrap();
    assert!(std::fs::read(&path).unwrap().starts_with(b"VATHILG2"));
    let s = common::open(&path, b"Pooja-Gosika-new-pass-77").unwrap();
    s.verify().unwrap();
    assert_eq!(audit_file(&path).unwrap().hashes.len(), 7);
}
