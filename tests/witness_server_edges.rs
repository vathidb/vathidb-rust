//! The witness server and client: slow clients, its key file, replayed answers, old anchors.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use common::{PASSWORD, tmp};
use vathidb::signing::Identity;
use vathidb::witness::{Book, WitnessAnchor, fetch_key, serve};
use vathidb::{Anchor, KdfParams, Store};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vathidb-h3w-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn witness_in(d: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || serve(listener, Book::new(d).unwrap()));
    address
}

fn open(path: &PathBuf, anchor: impl Anchor + 'static) -> Result<Store, vathidb::VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor)
        .open(path, PASSWORD)
}

// ---------------------------------------------------------------- slow clients

/// 256 connections that each send one byte every 5 s keep the witness from answering anyone,
/// for as long as they keep dripping: the server's 10 s limit is per read, not per request.
#[test]
fn dripping_clients_must_not_stop_the_witness() {
    let address = witness_in(dir("drip"));
    let stop = Arc::new(AtomicBool::new(false));
    let mut held = Vec::new();
    for _ in 0..260 {
        let Ok(mut s) = TcpStream::connect(&address) else {
            continue;
        };
        let stop = Arc::clone(&stop);
        held.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if s.write_all(b"K").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        }));
    }
    // Well past the server's 10 s read limit.
    std::thread::sleep(Duration::from_secs(25));
    let start = Instant::now();
    let answer = fetch_key(&address).map(|_| ()).map_err(|e| e.to_string());
    let took = start.elapsed();
    stop.store(true, Ordering::SeqCst);
    assert!(
        answer.is_ok(),
        "after 25 s of dripping, a KEY request got {answer:?} after {took:?}"
    );
}

// ---------------------------------------------------------------- key file

/// An unfinished key file (a short run of hex digits) is replaced. Two witness programs that
/// start together on it can each end up holding a different key, so one serves under a key
/// that is not on disk.
#[test]
fn two_starts_over_an_unfinished_key_file_keep_one_key() {
    let mut split = 0;
    for round in 0..40 {
        let d = dir(&format!("seed-race-{round}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("witness.key"), b"abcd").unwrap();
        let gate = Arc::new(Barrier::new(2));
        let keys: Vec<_> = (0..2)
            .map(|_| {
                let (d, gate) = (d.clone(), Arc::clone(&gate));
                std::thread::spawn(move || {
                    gate.wait();
                    Book::new(&d).map(|b| b.key())
                })
            })
            .collect();
        let keys: Vec<_> = keys.into_iter().map(|t| t.join().unwrap()).collect();
        let on_disk = Book::new(&d).unwrap().key();
        if keys.iter().any(|k| k.as_ref().ok() != Some(&on_disk)) {
            split += 1;
        }
        let _ = std::fs::remove_dir_all(&d);
    }
    assert_eq!(
        split, 0,
        "{split} of 40 rounds: a started witness holds a key not on disk"
    );
}

/// A key file emptied by damage (a truncated file) is silently replaced by a new key; the
/// `witness-key` path (`Book::new` on an existing file) does it too, while a running witness
/// still signs with the old key.
#[test]
fn an_emptied_key_file_is_reported_not_replaced() {
    let d = dir("seed-empty");
    let first = Book::new(&d).unwrap().key();
    std::fs::write(d.join("witness.key"), b"").unwrap();
    let again = Book::new(&d).map(|b| b.key());
    assert!(
        again.as_ref().map_or(true, |k| *k == first),
        "an emptied witness.key was replaced by a new key without an error"
    );
}

// ---------------------------------------------------------------- replay in plain mode

/// A relay that passes everything on, except that once `replay` is set it answers a `SAVE`
/// with the last `OK` answer it saw, and never passes the save on.
fn replaying_relay(to: String) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let replay = Arc::new(AtomicBool::new(false));
    let last_ok: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let flag = Arc::clone(&replay);
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let mut reader = BufReader::new(client.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let mut client = client;
            let replayed = last_ok.lock().unwrap().clone();
            if let (true, Some(ok)) = (
                line.starts_with("SAVE ") && flag.load(Ordering::SeqCst),
                replayed,
            ) {
                let _ = client.write_all(format!("{ok}\n").as_bytes());
                continue;
            }
            let mut server = TcpStream::connect(&to).unwrap();
            server.write_all(line.as_bytes()).unwrap();
            let mut reply = String::new();
            BufReader::new(server.try_clone().unwrap())
                .read_line(&mut reply)
                .unwrap();
            if line.starts_with("SAVE ") && reply.starts_with("OK ") {
                *last_ok.lock().unwrap() = Some(reply.trim_end().to_owned());
            }
            let _ = client.write_all(reply.as_bytes());
        }
    });
    (address, replay)
}

/// in the `plain()` mode a pinned client offers for older witnesses: a replayed
/// `OK <cosignature>` hides a new signer from the witness, and the copy from before is then
/// accepted at the honest witness.
#[test]
fn a_replayed_cosignature_must_not_hide_a_new_signer_in_plain_mode() {
    let real = witness_in(dir("replay"));
    let key = fetch_key(&real).unwrap();
    let (relay, replay) = replaying_relay(real.clone());
    let path = tmp("wserver-replay");
    let through = || WitnessAnchor::pinned(&relay, key.clone()).plain();
    let mut s = open(&path, through()).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    replay.store(true, Ordering::SeqCst);
    let mut s = open(&path, through()).unwrap();
    let trusted = s.trust(&Identity::generate().public());
    drop(s);
    // The replayed answer is caught, so the change is not taken as anchored.
    let caught = trusted.unwrap_err().to_string();
    assert!(
        caught.contains("does not hold the anchor just saved"),
        "{caught}"
    );
}

// ---------------------------------------------------------------- legacy anchors

/// An anchor saved without an owner signature (as before owner-signed anchors) can be taken
/// over by anyone who reaches the witness: they sign the same state with a key of their own,
/// and from then on the owner's saves are refused and its opens fail.
#[test]
fn an_unsigned_anchor_cannot_be_claimed_by_a_stranger() {
    use ed25519_dalek::{Signer, SigningKey};
    let wdir = dir("legacy");
    let address = witness_in(wdir.clone());
    let path = tmp("wserver-legacy");
    let key = fetch_key(&address).unwrap();
    let mut s = open(&path, WitnessAnchor::pinned(&address, key.clone())).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let salt = hex::encode(s.salt());
    drop(s);
    // Make the stored anchor look like one from before owner signatures: no owner, no sig.
    let file = wdir.join(format!("{salt}.json"));
    let text = std::fs::read_to_string(&file).unwrap();
    let cut = text.find(r#","owner":"#).unwrap();
    std::fs::write(&file, format!("{}}}", &text[..cut])).unwrap();
    // The owner still opens it.
    assert!(open(&path, WitnessAnchor::pinned(&address, key.clone())).is_ok());

    // A stranger with no key: LOAD it, sign the same fields with a key of its own, SAVE.
    let stranger = WitnessAnchor::new(&address).plain();
    let raw = stranger
        .load(&hex::decode(&salt).unwrap())
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let mine = SigningKey::from_bytes(&[7u8; 32]);
    let st = &v["settings"];
    let msg = format!(
        "vathidb|anchor-owner|v1|salt={salt}|count={}|head={}|signers={}|pq={}|slh={}|root={}|tag={}",
        v["count"],
        v["head"].as_str().unwrap(),
        st["signers"],
        st["pq"],
        st["slh"],
        v["root"].as_str().unwrap(),
        v["tag"].as_str().unwrap()
    );
    let sig = mine.sign(msg.as_bytes()).to_bytes();
    let claimed = format!(
        r#"{},"owner":"{}","sig":"{}"}}"#,
        raw.strip_suffix('}').unwrap(),
        hex::encode(mine.verifying_key().to_bytes()),
        hex::encode(sig)
    );
    let saved = stranger.save(&hex::decode(&salt).unwrap(), &claimed);
    let after = open(&path, WitnessAnchor::pinned(&address, key)).map(|_| ());
    assert!(
        after.is_ok(),
        "stranger's save: {saved:?}; the owner then gets {after:?}"
    );
}
