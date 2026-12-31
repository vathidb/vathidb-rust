//! A witness operator enrols a database's owner, so a stranger who reads the salt can't claim
//! the database at the witness first, and an enrolled owner can take back a claimed witness.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

use common::{PASSWORD, tmp};
use ed25519_dalek::{Signer, SigningKey};
use vathidb::witness::{Book, WitnessAnchor, enrol, serve};
use vathidb::{KdfParams, Store, VathiDbError};

fn witness(dir: &Path, enrolled_only: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let book = Book::new(dir).unwrap().enrolled_only(enrolled_only);
    std::thread::spawn(move || serve(listener, book));
    address
}

fn folder(name: &str) -> PathBuf {
    let dir = tmp(name).with_extension("d");
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn open(path: &Path, address: &str) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(WitnessAnchor::new(address))
        .open(path, PASSWORD)
}

fn ask(address: &str, request: &str) -> String {
    let mut s = TcpStream::connect(address).unwrap();
    s.write_all(format!("{request}\n").as_bytes()).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    reply
}

/// An anchor signed by a stranger's own key, valid in form, for `salt`.
fn stranger_anchor(salt: &str) -> String {
    let key = SigningKey::from_bytes(&[42; 32]);
    let owner = hex::encode(key.verifying_key().to_bytes());
    let (count, head, tag) = (999_999, "00".repeat(32), "00".repeat(32));
    let signed = format!(
        "vathidb|anchor-owner|v1|salt={salt}|count={count}|head={head}|signers=0|pq=0|slh=0|root=|tag={tag}"
    );
    let sig = hex::encode(key.sign(signed.as_bytes()).to_bytes());
    format!(
        r#"{{"count":{count},"head":"{head}","settings":null,"tag":"{tag}","owner":"{owner}","sig":"{sig}"}}"#
    )
}

/// Pooja's database with one record and no witness yet; its salt and anchor owner.
fn database(name: &str) -> (PathBuf, String, String) {
    let path = tmp(name);
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .open(&path, PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika's record").unwrap();
    (path, hex::encode(s.salt()), s.anchor_owner())
}

#[test]
fn an_enrolled_owner_takes_back_a_witness_a_stranger_claimed_first() {
    let dir = folder("enrol-takeback");
    let address = witness(&dir, false);
    let (path, salt, owner) = database("enrol-takeback-db");
    // Without an enrolment the stranger's claim is kept: the limit enrolment removes.
    assert!(ask(&address, &format!("SAVE {salt} {}", stranger_anchor(&salt))).starts_with("OK"));
    assert!(open(&path, &address).is_err());
    enrol(&dir, &hex::decode(&salt).unwrap(), &owner).unwrap();
    let mut s = open(&path, &address).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    drop(s);
    let again = ask(&address, &format!("SAVE {salt} {}", stranger_anchor(&salt)));
    assert!(again.contains("enrolled"), "{again}");
    assert!(open(&path, &address).is_ok());
}

#[test]
fn an_enrolled_only_witness_refuses_databases_it_does_not_know() {
    let dir = folder("enrol-only");
    let address = witness(&dir, true);
    let (path, salt, owner) = database("enrol-only-db");
    let refused = open(&path, &address).err().unwrap().to_string();
    assert!(refused.contains("only for enrolled databases"), "{refused}");
    let reply = ask(&address, &format!("SAVE {salt} {}", stranger_anchor(&salt)));
    assert!(reply.contains("enrolled"), "{reply}");
    enrol(&dir, &hex::decode(&salt).unwrap(), &owner).unwrap();
    let mut s = open(&path, &address).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Gosika").unwrap();
}

#[test]
fn the_enrolled_owner_still_saves_after_a_key_rotation() {
    let dir = folder("enrol-rotate");
    let address = witness(&dir, true);
    let (path, salt, owner) = database("enrol-rotate-db");
    enrol(&dir, &hex::decode(&salt).unwrap(), &owner).unwrap();
    let mut s = open(&path, &address).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    assert_ne!(s.anchor_owner(), owner);
    let pooja = s.owner_identity();
    s.put(&pooja, b"after the rotation").unwrap();
    drop(s);
    assert!(open(&path, &address).is_ok());
}

#[test]
fn a_bad_enrolment_is_refused() {
    let dir = folder("enrol-bad");
    assert!(enrol(&dir, &[1; 16], "not-a-key").is_err());
    assert!(enrol(&dir, &[], &"ab".repeat(32)).is_err());
}
