//! Merkle roots in commits, and proofs that check against them.

mod common;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, open, tmp};
use vathidb::merkle::{verify_consistency, verify_inclusion};
use vathidb::store::audit_file;
use vathidb::{Store, VathiDbError};

fn last_commit_root(path: &std::path::Path) -> Option<String> {
    let entries = read_entries(path);
    let commit = entries
        .iter()
        .rev()
        .find(|e| e["type"] == "commit")
        .unwrap();
    commit["root"].as_str().map(String::from)
}

fn store_with(name: &str, n: usize) -> (std::path::PathBuf, Store) {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for i in 0..n {
        s.put(&pooja, format!("Pooja Gosika {i}").as_bytes())
            .unwrap();
    }
    (path, s)
}

#[test]
fn every_commit_stores_the_root_and_proofs_check_against_it() {
    let (path, s) = store_with("merkle-prove", 11);
    let root = s.merkle_root();
    assert_eq!(last_commit_root(&path), Some(hex::encode(root)));
    assert_eq!(audit_file(&path).unwrap().root, root);
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(s.merkle_root(), root);
    for id in 0..11 {
        let proof = s.prove_record(id).unwrap();
        assert!(verify_inclusion(
            &s.record_hash(id).unwrap(),
            &proof,
            (id, 11),
            &root
        ));
        assert!(!verify_inclusion(
            &s.record_hash((id + 1) % 11).unwrap(),
            &proof,
            (id, 11),
            &root
        ));
    }
    assert!(matches!(
        s.prove_record(11),
        Err(VathiDbError::NotFound(11))
    ));
}

#[test]
fn a_later_root_proves_it_only_added_records() {
    let (_, mut s) = store_with("merkle-consistency", 5);
    let old_root = s.merkle_root();
    let pooja = s.owner_identity();
    for i in 0..6 {
        s.put(&pooja, format!("later {i}").as_bytes()).unwrap();
    }
    let proof = s.prove_append_only(5).unwrap();
    let now = s.len() as u64;
    assert!(verify_consistency(
        &proof,
        (5, &old_root),
        (now, &s.merkle_root())
    ));
    let other = store_with("merkle-consistency-other", 5).1.merkle_root();
    assert!(!verify_consistency(
        &proof,
        (5, &other),
        (now, &s.merkle_root())
    ));
}

#[test]
fn a_changed_root_is_refused_by_open_and_audit() {
    let (path, s) = store_with("merkle-tamper", 3);
    drop(s);
    edit_entries(&path, |entries| {
        let last = entries.iter().rposition(|e| e["type"] == "commit").unwrap();
        entries[last]["root"] = hex::encode([7u8; 32]).into();
    });
    assert!(open(&path, PASSWORD).is_err());
    assert!(matches!(audit_file(&path), Err(VathiDbError::Corrupt(_))));
}

#[test]
fn an_older_file_gets_roots_from_its_next_write() {
    let path = tmp("merkle-v7");
    std::fs::copy("tests/fixtures/v7.log", &path).unwrap();
    assert_eq!(last_commit_root(&path), None);
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"from Pooja").unwrap();
    assert_eq!(last_commit_root(&path), Some(hex::encode(s.merkle_root())));
    drop(s);
    assert_eq!(
        audit_file(&path).unwrap().root,
        open(&path, PASSWORD).unwrap().merkle_root()
    );
}

#[test]
fn a_checkpoint_keeps_the_root_without_rereading_the_records() {
    let (path, mut s) = store_with("merkle-ckpt", 9);
    s.checkpoint().unwrap();
    drop(s);
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"after the checkpoint").unwrap();
    assert_eq!(audit_file(&path).unwrap().root, s.merkle_root());
    assert_eq!(last_commit_root(&path), Some(hex::encode(s.merkle_root())));
    let _ = std::fs::remove_file(vathidb::store::checkpoint_path(&path));
}
