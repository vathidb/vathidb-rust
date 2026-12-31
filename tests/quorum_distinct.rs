//! A quorum refuses the same witness listed twice.

use std::net::TcpListener;

use vathidb::witness::{Book, QuorumAnchor, Witness, WitnessAnchor, fetch_key, serve};

fn witness(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("vathidb-qd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || serve(listener, Book::new(dir).unwrap()));
    address
}

#[test]
fn one_witness_twice_is_refused() {
    let (a, b) = (witness("a"), witness("b"));
    let (ka, kb) = (fetch_key(&a).unwrap(), fetch_key(&b).unwrap());
    let twice: Vec<Witness> = vec![
        Box::new(WitnessAnchor::pinned(&a, ka.clone())),
        Box::new(WitnessAnchor::pinned(&a, ka.clone())),
        Box::new(WitnessAnchor::pinned(&b, kb.clone())),
    ];
    assert!(QuorumAnchor::new(twice, 2).is_err());
    let distinct: Vec<Witness> = vec![
        Box::new(WitnessAnchor::pinned(&a, ka)),
        Box::new(WitnessAnchor::pinned(&b, kb)),
        Box::new(WitnessAnchor::new(&witness("c"))),
    ];
    assert!(QuorumAnchor::new(distinct, 2).is_ok());
}
