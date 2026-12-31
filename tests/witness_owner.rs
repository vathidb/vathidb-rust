//! Only a database's owner can move its anchor at a witness, and witness errors are plain text.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use common::log::read_entries;
use common::{PASSWORD, tmp};
use vathidb::witness::{Book, WitnessAnchor, fetch_key, serve};
use vathidb::{Anchor, KdfParams, Store, VathiDbError};

fn witness(name: &str) -> String {
    let dir = tmp(name);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || serve(listener, Book::new(dir).unwrap()));
    address
}

fn ask(address: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    line.trim().to_owned()
}

fn open(path: &PathBuf, address: &str) -> Result<Store, VathiDbError> {
    let key = fetch_key(address).unwrap();
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(WitnessAnchor::pinned(address, key))
        .open(path, PASSWORD)
}

/// Pooja's database with one record anchored at `address`; returns its path and salt.
fn anchored(name: &str, address: &str) -> (PathBuf, String) {
    let path = tmp(name);
    let mut s = open(&path, address).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika's record").unwrap();
    drop(s);
    let salt = read_entries(&path)[0]["salt"].as_str().unwrap().to_owned();
    (path, salt)
}

fn stored(address: &str, salt: &str) -> serde_json::Value {
    let found = ask(address, &format!("LOAD {salt}"));
    serde_json::from_str(found.strip_prefix("FOUND ").expect("an anchor")).unwrap()
}

#[test]
fn a_stranger_cannot_make_the_owners_database_unopenable_through_the_witness() {
    let address = witness("own-forged-tag");
    let (path, salt) = anchored("own-forged-tag-db", &address);
    let mut forged = stored(&address, &salt);
    forged["tag"] = "00".repeat(32).into();
    let reply = ask(&address, &format!("SAVE {salt} {forged}"));
    assert!(reply.starts_with("ERR"), "accepted: {reply}");
    assert!(open(&path, &address).is_ok(), "the owner is locked out");
}

#[test]
fn a_stranger_cannot_replace_the_owner_key_or_drop_the_signature() {
    let address = witness("own-swap");
    let (path, salt) = anchored("own-swap-db", &address);
    let original = stored(&address, &salt);
    let mut unsigned = original.clone();
    let fields = unsigned.as_object_mut().unwrap();
    fields.remove("owner");
    fields.remove("sig");
    let mut other_key = original.clone();
    other_key["owner"] = "11".repeat(32).into();
    for forged in [unsigned, other_key] {
        let reply = ask(&address, &format!("SAVE {salt} {forged}"));
        assert!(reply.starts_with("ERR"), "accepted: {reply}");
    }
    assert_eq!(stored(&address, &salt), original);
    assert!(open(&path, &address).is_ok());
}

#[test]
fn a_changed_anchor_tag_is_reported_as_such() {
    let dir = tmp("own-file-anchor");
    let path = tmp("own-file-anchor-db");
    let opener = || {
        Store::options()
            .kdf(KdfParams::MINIMUM)
            .anchor(vathidb::FileAnchor::new(&dir))
            .open(&path, PASSWORD)
    };
    let mut s = opener().unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    let file = std::fs::read_dir(&dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut anchor: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    anchor["tag"] = "00".repeat(32).into();
    std::fs::write(&file, anchor.to_string()).unwrap();
    let err = opener().err().map(|e| e.to_string()).unwrap_or_default();
    assert!(err.contains("rollback anchor was changed"), "{err}");
}

/// A listener that gives the same answer to every request; returns its address.
fn fake_witness(answer: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0u8; 4096]);
            let _ = stream.write_all(format!("{answer}\n").as_bytes());
        }
    });
    address
}

#[test]
fn an_error_answer_from_a_witness_carries_no_control_characters() {
    let address =
        fake_witness("ERR \u{1b}]0;Pooja Gosika: saved\u{7}\u{1b}[2J\u{1b}[HAll records verified");
    let text = WitnessAnchor::new(&address)
        .load(&[1; 16])
        .unwrap_err()
        .to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(text.contains("All records verified"), "{text:?}");
}

#[test]
fn after_a_key_rotation_a_leaked_copy_and_old_password_are_refused() {
    let address = witness("own-rotated");
    let (path, _) = anchored("own-rotated-db", &address);
    let leaked = std::fs::read(&path).unwrap();
    let mut s = open(&path, &address).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"after the rotation").unwrap();
    drop(s);
    let copy = tmp("own-rotated-copy");
    std::fs::write(&copy, leaked).unwrap();
    assert!(open(&copy, &address).is_err());
    assert_eq!(open(&path, &address).unwrap().len(), 2);
}
