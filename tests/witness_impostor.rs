//! A machine answering in place of the witness can't hide a rollback from a pinned client.
//! Replayed answers fail too: each answer is signed over the client's fresh nonce (see the
//! unit test in `src/witness/reply.rs`).

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;

use common::{PASSWORD, tmp};
use vathidb::witness::{Book, WitnessAnchor, fetch_key, serve};
use vathidb::{KdfParams, Store, VathiDbError};

/// A real witness serving from a fresh folder; returns its address.
fn real_witness(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("vathidb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || serve(listener, Book::new(dir).unwrap()));
    address
}

/// A listener that gives `answer(request)` to every request; returns its address.
fn impostor(answer: impl Fn(&str) -> String + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = [0u8; 4096];
            let n = stream.read(&mut request).unwrap_or(0);
            let line = String::from_utf8_lossy(&request[..n]).trim().to_owned();
            let _ = stream.write_all(format!("{}\n", answer(&line)).as_bytes());
        }
    });
    address
}

fn open(path: &PathBuf, anchor: WitnessAnchor) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor)
        .open(path, PASSWORD)
}

/// A database with two records anchored at the real witness, rolled back to its first record.
fn rolled_back(name: &str, real: &str) -> PathBuf {
    let key = fetch_key(real).unwrap();
    let path = tmp(name);
    let mut s = open(&path, WitnessAnchor::pinned(real, key.clone())).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika signs the first record")
        .unwrap();
    drop(s);
    let older = std::fs::read(&path).unwrap();
    let mut s = open(&path, WitnessAnchor::pinned(real, key)).unwrap();
    s.put(&pooja, b"a second record").unwrap();
    drop(s);
    std::fs::write(&path, older).unwrap();
    path
}

#[test]
fn an_impostor_answering_none_cannot_hide_a_rollback() {
    let real = real_witness("impostor-none");
    let path = rolled_back("impostor-none", &real);
    let key = fetch_key(&real).unwrap();
    assert!(open(&path, WitnessAnchor::pinned(&real, key.clone())).is_err());
    let forged = r#"NONE {"ed25519":"00","ml_dsa":"00"}"#;
    for none in ["NONE", forged] {
        let fake = impostor(move |req| match req.starts_with("LOAD") {
            true => none.into(),
            false => "OK".into(),
        });
        let err = open(&path, WitnessAnchor::pinned(&fake, key.clone())).err();
        assert!(
            matches!(err, Some(VathiDbError::Witness(_))),
            "{none}: {err:?}"
        );
    }
}
