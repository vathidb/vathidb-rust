//! Rollback anchors cover retirements and grants, survive a stale witness, and know a copy from before a key rotation.

mod common;

use std::path::{Path, PathBuf};

use common::witness_cli::{vathidb_in, witness};
use common::{PASSWORD, tmp};
use vathidb::signing::Identity;
use vathidb::{FileAnchor, KdfParams, Store, VathiDbError};

fn anchors(name: &str) -> PathBuf {
    let d = tmp(name).with_extension("anchors");
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open(db: &Path, dir: &Path) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(FileAnchor::new(dir))
        .open(db, PASSWORD)
}

#[test]
fn a_copy_from_before_a_retirement_is_refused() {
    let (db, dir) = (tmp("ancov-retire"), anchors("ancov-retire"));
    let mut s = open(&db, &dir).unwrap();
    let owner = s.owner_identity();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.put(&owner, b"first").unwrap();
    let old = std::fs::read(&db).unwrap();
    // Pooja's signing key leaked: retire it.
    s.retire_signer(&pooja.public_key()).unwrap();
    drop(s);
    std::fs::write(&db, old).unwrap();
    let r = open(&db, &dir);
    let reopened = r.as_ref().map(|s| s.is_retired(&pooja.public_key()));
    assert!(
        r.is_err(),
        "the copy from before the retirement opened; retired now: {reopened:?}"
    );
}

#[test]
fn a_copy_from_before_a_grant_is_refused() {
    let (db, dir) = (tmp("ancov-grant"), anchors("ancov-grant"));
    let mut s = open(&db, &dir).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    let old = std::fs::read(&db).unwrap();
    s.grant(&pooja.public_key(), &["orders"]).unwrap();
    drop(s);
    std::fs::write(&db, old).unwrap();
    let r = open(&db, &dir);
    let limited = r
        .as_ref()
        .map(|s| s.allowed_collections(&pooja.public_key(), 0).is_some());
    assert!(
        r.is_err(),
        "the copy from before the grant opened; limited: {limited:?}"
    );
}

#[test]
fn a_copy_from_before_a_rotation_can_be_accepted_on_purpose() {
    let (db, dir) = (tmp("ancov-rot"), anchors("ancov-rot"));
    let mut s = open(&db, &dir).unwrap();
    let owner = s.owner_identity();
    s.put(&owner, b"first").unwrap();
    let old = std::fs::read(&db).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let owner = s.owner_identity();
    s.put(&owner, b"second").unwrap();
    drop(s);
    std::fs::write(&db, old).unwrap();
    let plain = open(&db, &dir).err().map(|e| e.to_string());
    let accepted = Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(FileAnchor::new(&dir))
        .accept_older_copy(true)
        .open(&db, PASSWORD)
        .map(|s| s.len());
    assert!(
        accepted.is_ok(),
        "plain open: {plain:?}; accept_older_copy: {:?}",
        accepted.err().map(|e| e.to_string())
    );
}

fn cli(state: &Path, args: &[&str], env: &[(&str, &str)]) -> String {
    let o = vathidb_in(state, args, env);
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout).trim(),
        String::from_utf8_lossy(&o.stderr).trim()
    )
}

#[test]
fn a_witness_that_fell_behind_does_not_override_the_local_anchor() {
    let state = tmp("ancov-local").with_extension("state");
    let _ = std::fs::remove_dir_all(&state);
    let address = witness(&tmp("ancov-local-w").with_extension("d"));
    let db = tmp("ancov-local-db");
    let d = db.to_str().unwrap();
    let w = [("VATHIDB_WITNESS", address.as_str())];
    // Written with the witness, then for a while without it.
    println!("{}", cli(&state, &["put", d, "Pooja 1"], &w));
    println!("{}", cli(&state, &["put", d, "Pooja 2"], &[]));
    let old = std::fs::read(&db).unwrap();
    println!("{}", cli(&state, &["put", d, "Pooja 3"], &[]));
    std::fs::write(&db, old).unwrap();
    let local = cli(&state, &["get", d, "0"], &[]);
    let with_witness = cli(&state, &["get", d, "0"], &w);
    assert!(
        local.contains("rollback") && with_witness.contains("rollback"),
        "local only: {local:?}; with the witness again: {with_witness:?}"
    );
}

#[test]
fn after_the_stale_witness_the_local_anchor_still_refuses_the_old_copy() {
    let state = tmp("ancov-local2").with_extension("state");
    let _ = std::fs::remove_dir_all(&state);
    let address = witness(&tmp("ancov-local2-w").with_extension("d"));
    let db = tmp("ancov-local2-db");
    let d = db.to_str().unwrap();
    let w = [("VATHIDB_WITNESS", address.as_str())];
    cli(&state, &["put", d, "Pooja 1"], &w);
    cli(&state, &["put", d, "Pooja 2"], &[]);
    let old = std::fs::read(&db).unwrap();
    cli(&state, &["put", d, "Pooja 3"], &[]);
    std::fs::write(&db, old).unwrap();
    cli(&state, &["get", d, "0"], &w);
    let local = cli(&state, &["get", d, "0"], &[]);
    assert!(
        local.contains("rollback"),
        "local only, afterwards: {local:?}"
    );
}

fn ask(address: &str, request: &str) -> String {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    line.trim().to_owned()
}

#[test]
fn a_stranger_cannot_claim_a_database_at_a_witness_before_its_owner() {
    let state = tmp("ancov-squat").with_extension("state");
    let _ = std::fs::remove_dir_all(&state);
    let address = witness(&tmp("ancov-squat-w").with_extension("d"));
    let db = tmp("ancov-squat-db");
    let d = db.to_str().unwrap();
    // Pooja's database, used with the local anchor only so far.
    cli(&state, &["put", d, "Pooja 1"], &[]);
    let salt = common::log::read_entries(&db)[0]["salt"]
        .as_str()
        .unwrap()
        .to_owned();
    // No key: an unsigned anchor with a high count.
    let squat = format!(
        r#"{{"count":999999,"head":"{}","settings":{{"signers":9,"pq":9,"slh":9}},"tag":"00"}}"#,
        "00".repeat(32)
    );
    let reply = ask(&address, &format!("SAVE {salt} {squat}"));
    let w = [("VATHIDB_WITNESS", address.as_str())];
    let got = cli(&state, &["get", d, "0"], &w);
    assert_eq!(got, "Pooja 1", "witness said {reply:?} to the stranger");
}
