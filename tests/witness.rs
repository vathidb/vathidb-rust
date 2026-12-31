//! A rollback witness on another "machine" (a thread on a local port) catches restored copies.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use common::{PASSWORD, tmp};
use vathidb::witness::{Book, QuorumAnchor, WitnessAnchor, fetch_key, serve};
use vathidb::{Anchor, FileAnchor, KdfParams, Store, VathiDbError};

/// A witness serving anchors from a fresh folder; returns its address.
fn witness(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("vathidb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || serve(listener, Book::new(dir).unwrap()));
    address
}

fn open(path: &PathBuf, address: &str) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(WitnessAnchor::new(address))
        .open(path, PASSWORD)
}

fn ask(address: &str, request: &[u8]) -> String {
    let mut s = TcpStream::connect(address).unwrap();
    s.write_all(request).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    reply
}

#[test]
fn a_restored_older_copy_is_refused() {
    let address = witness("witness-rollback");
    let path = tmp("witness-rollback");
    let mut s = open(&path, &address).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika signs the first record")
        .unwrap();
    drop(s);
    let older = std::fs::read(&path).unwrap();
    let mut s = open(&path, &address).unwrap();
    s.put(&pooja, b"a second record").unwrap();
    drop(s);
    std::fs::write(&path, older).unwrap();
    let err = open(&path, &address).err().unwrap();
    assert!(
        matches!(
            err,
            VathiDbError::RolledBack {
                anchored: 2,
                found: 1
            }
        ),
        "{err}"
    );
}

#[test]
fn the_witness_refuses_to_move_an_anchor_back() {
    let address = witness("witness-back");
    let path = tmp("witness-back");
    let mut s = open(&path, &address).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    s.put(&pooja, b"Gosika").unwrap();
    let salt = common::log::read_entries(&path)[0]["salt"]
        .as_str()
        .unwrap()
        .to_owned();
    let load = || ask(&address, format!("LOAD {salt}\n").as_bytes());
    let two = load().strip_prefix("FOUND ").unwrap().trim().to_owned();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let three = load();
    // The owner's own signed anchor from two records can't replace the one from three.
    assert_eq!(
        ask(&address, format!("SAVE {salt} {two}\n").as_bytes()),
        "ERR rollback witness: anchor has 3 records, not 2\n"
    );
    let unsigned = r#"{"count":9,"head":"aa","settings":null,"tag":"00"}"#;
    assert_eq!(
        ask(&address, format!("SAVE {salt} {unsigned}\n").as_bytes()),
        "ERR rollback witness: the anchor carries no owner signature\n"
    );
    assert_eq!(load(), three);
}

#[test]
fn bad_requests_get_an_error_line() {
    let address = witness("witness-bad");
    let long = format!("LOAD {}\n", "a".repeat(9000));
    for request in [
        "LOAD ../../etc\n",
        "LOAD ABABABABABABABABABABABABABABABAB\n",
        "SAVE abababababababababababababababab not-json\n",
        "DROP abababababababababababababababab\n",
        "LOAD abababababababababababababababab",
        long.as_str(),
    ] {
        let reply = ask(&address, request.as_bytes());
        assert!(reply.starts_with("ERR "), "{request:?} got {reply:?}");
    }
    assert_eq!(
        ask(&address, b"LOAD abababababababababababababababab\n"),
        "NONE\n"
    );
}

#[test]
fn an_unreachable_witness_stops_writes_and_opens() {
    let down = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let path = tmp("witness-down");
    let mut s = open(&path, &down).unwrap();
    let pooja = s.owner_identity();
    let err = s.put(&pooja, b"Pooja").unwrap_err();
    // The record is on disk; only the anchor is behind until the witness answers.
    assert!(matches!(err, VathiDbError::SavedNotAnchored(_)), "{err}");
    drop(s);
    let up = witness("witness-up");
    let mut s = open(&path, &up).unwrap();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    let err = open(&path, &down).err().unwrap();
    assert!(matches!(err, VathiDbError::Io(_)), "{err}");
}

#[test]
fn a_rewritten_history_with_more_records_is_refused() {
    let address = witness("witness-rewrite");
    let path = tmp("witness-rewrite");
    let mut s = open(&path, &address).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika signs the first record")
        .unwrap();
    drop(s);
    let copy = tmp("witness-rewrite-copy");
    std::fs::copy(&path, &copy).unwrap();
    // The honest database grows across opens, so each save after the first needs a proof.
    for text in ["second", "third"] {
        let mut s = open(&path, &address).unwrap();
        s.put(&pooja, text.as_bytes()).unwrap();
    }
    // The owner rebuilds another history from the copy, away from the witness, with more records.
    let dir = std::env::temp_dir().join(format!("vathidb-rewrite-anchor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut b = Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(FileAnchor::new(&dir))
        .open(&copy, PASSWORD)
        .unwrap();
    for text in ["changed second", "changed third", "fourth"] {
        b.put(&pooja, text.as_bytes()).unwrap();
    }
    let file = std::fs::read_dir(&dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let salt = hex::decode(file.file_stem().unwrap().to_str().unwrap()).unwrap();
    let forged = std::fs::read_to_string(&file).unwrap();
    let prove = |old: u64| Ok(b.prove_append_only(old)?.path);
    let err = WitnessAnchor::new(&address)
        .save_proven(&salt, &forged, &prove)
        .unwrap_err();
    assert!(err.to_string().contains("does not extend"), "{err}");
    let s = open(&path, &address).unwrap();
    assert_eq!(s.len(), 3);
}

fn open_with(path: &PathBuf, anchor: impl Anchor + 'static) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor)
        .open(path, PASSWORD)
}

#[test]
fn writes_need_a_cosignature_from_the_pinned_witness() {
    let (address, other) = (witness("witness-pin"), witness("witness-pin-other"));
    let path = tmp("witness-pin");
    let pinned = WitnessAnchor::pinned(&address, fetch_key(&address).unwrap());
    let mut s = open_with(&path, pinned).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    // A wrong witness fails the encrypted exchange; without encryption, its cosignature.
    let path = tmp("witness-pin-wrong");
    let wrong = WitnessAnchor::pinned(&address, fetch_key(&other).unwrap());
    let mut s = open_with(&path, wrong).unwrap();
    let err = s.put(&s.owner_identity(), b"Pooja").unwrap_err();
    assert!(
        err.to_string().contains("not signed by the pinned witness"),
        "{err}"
    );
    let path = tmp("witness-pin-wrong-plain");
    let wrong = WitnessAnchor::pinned(&address, fetch_key(&other).unwrap()).plain();
    let mut s = open_with(&path, wrong).unwrap();
    let err = s.put(&s.owner_identity(), b"Pooja").unwrap_err();
    assert!(err.to_string().contains("cosignature"), "{err}");
}

#[test]
fn a_quorum_keeps_working_with_one_witness_down() {
    let closed = || {
        let address = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
        address.unwrap().to_string()
    };
    let down = closed();
    let down_too = std::iter::repeat_with(closed).find(|a| *a != down).unwrap();
    let quorum = |names: [&str; 2]| {
        let mut all: Vec<vathidb::witness::Witness> = names
            .map(|n| Box::new(WitnessAnchor::new(&witness(n))) as vathidb::witness::Witness)
            .into();
        all.push(Box::new(WitnessAnchor::new(&down)));
        QuorumAnchor::new(all, 2).unwrap()
    };
    let path = tmp("witness-quorum");
    let mut s = open_with(&path, quorum(["quorum-a", "quorum-b"])).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    let lone = vec![
        Box::new(WitnessAnchor::new(&down)) as vathidb::witness::Witness,
        Box::new(WitnessAnchor::new(&down_too)),
        Box::new(WitnessAnchor::new(&witness("quorum-c"))),
    ];
    let mut s = open_with(
        &tmp("witness-quorum-low"),
        QuorumAnchor::new(lone, 2).unwrap(),
    )
    .unwrap();
    let err = s.put(&s.owner_identity(), b"Pooja").unwrap_err();
    assert!(err.to_string().contains("1 of 3"), "{err}");
}
