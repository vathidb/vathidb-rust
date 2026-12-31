//! A database with a k-of-n council saves its anchor at a rollback witness, and a copy without the council is refused there.

mod common;

use std::net::TcpListener;

use common::{PASSWORD, tmp};
use vathidb::KdfParams;
use vathidb::signing::Identity;
use vathidb::store::{Member, Store};
use vathidb::witness::{Book, WitnessAnchor, serve};

fn witness(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("vathidb-wc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || serve(listener, Book::new(dir).unwrap()));
    address
}

fn open(path: &std::path::Path, address: &str) -> Result<Store, vathidb::VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(WitnessAnchor::new(address))
        .open(path, PASSWORD)
}

#[test]
fn a_council_database_saves_at_a_witness_and_a_stripped_copy_is_refused() {
    let address = witness("council");
    let path = tmp("witness-council");
    let mut s = open(&path, &address).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja before the council").unwrap();
    let before = std::fs::read(&path).unwrap();
    let ids: Vec<Identity> = (1..=3u8).map(|i| Identity::from_bytes(&[i; 32])).collect();
    s.set_council(ids.iter().map(Member::of).collect(), 2)
        .unwrap();
    s.put(&me, b"Pooja after the council").unwrap();
    drop(s);
    assert!(open(&path, &address).is_ok());
    // The copy from before the council is older than the witness's anchor.
    std::fs::write(&path, before).unwrap();
    assert!(open(&path, &address).is_err());
}
