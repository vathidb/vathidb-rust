//! Requests to a witness and its answers travel encrypted under ML-KEM-1024, so someone on the
//! network sees neither which database is anchored nor its anchor.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use common::{PASSWORD, tmp};
use vathidb::witness::{Book, WitnessAnchor, fetch_key, serve};
use vathidb::{Anchor, KdfParams, Store};

fn witness(name: &str) -> String {
    let dir = tmp(name);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || serve(listener, Book::new(dir).unwrap()));
    address
}

/// A relay in front of `to` that keeps a copy of every byte sent either way.
fn relay(to: String) -> (String, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let copy = Arc::clone(&seen);
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let server = TcpStream::connect(&to).unwrap();
            for (mut from, mut into) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                let seen = Arc::clone(&copy);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = from.read(&mut buf) {
                        seen.lock().unwrap().extend_from_slice(&buf[..n]);
                        if into.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = into.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    (address, seen)
}

fn written(anchor: WitnessAnchor, name: &str) -> Vec<u8> {
    let path = tmp(name);
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor)
        .open(&path, PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja Gosika").unwrap();
    s.salt().to_vec()
}

#[test]
fn nobody_on_the_network_sees_the_salt_or_the_anchor() {
    let real = witness("witness-pq");
    let key = fetch_key(&real).unwrap();
    let (address, seen) = relay(real.clone());
    let salt = written(WitnessAnchor::pinned(&address, key), "witness-pq-db");
    let traffic = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    assert!(traffic.starts_with("PQ "), "{traffic:.40}");
    for clear in [
        hex::encode(&salt).as_str(),
        "SAVE",
        "LOAD",
        "FOUND",
        "\"count\"",
    ] {
        assert!(
            !traffic.contains(clear),
            "{clear} went over the network in the clear"
        );
    }
    // The witness kept the anchor all the same.
    assert!(WitnessAnchor::new(&real).load(&salt).unwrap().is_some());
}

#[test]
fn a_plain_client_still_works_and_is_seen_in_the_clear() {
    let real = witness("witness-plain");
    let (address, seen) = relay(real);
    let salt = written(WitnessAnchor::new(&address).plain(), "witness-plain-db");
    let traffic = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    assert!(traffic.contains(&hex::encode(salt)));
}

#[test]
fn a_bad_pq_key_is_refused_in_one_line() {
    let real = witness("witness-pq-bad");
    let mut s = TcpStream::connect(&real).unwrap();
    s.write_all(b"PQ 00ff\n").unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    assert_eq!(answer, "ERR bad PQ key\n");
}
