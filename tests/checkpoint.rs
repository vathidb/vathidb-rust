//! Checkpoints: open skips what was verified before, and never trusts one that does not fit.

mod common;

use std::fs;
use std::path::PathBuf;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, tmp};
use vathidb::Store;
use vathidb::store::checkpoint_path;

/// Pooja's database with documents, a delete and a plain record, checkpointed.
fn checkpointed(name: &str) -> PathBuf {
    let path = tmp(name);
    let _ = fs::remove_file(checkpoint_path(&path));
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", b"Pooja Gosika")
        .unwrap();
    s.insert(&pooja, "people", "guest", b"a guest").unwrap();
    s.update(&pooja, "people", "pooja", b"Pooja Gosika, founder")
        .unwrap();
    s.delete(&pooja, "people", "guest").unwrap();
    s.put(&pooja, b"a plain record").unwrap();
    s.checkpoint().unwrap();
    path
}

fn open_full(path: &PathBuf) -> Store {
    Store::options()
        .full_verify(true)
        .open(path, PASSWORD)
        .unwrap()
}

#[test]
fn reopening_from_a_checkpoint_gives_the_same_documents() {
    let path = checkpointed("ckpt-same");
    assert!(checkpoint_path(&path).exists());
    let s = common::open(&path, PASSWORD).unwrap();
    let full = open_full(&path);
    for store in [&s, &full] {
        assert_eq!(store.keys("people"), vec!["pooja"]);
        assert_eq!(store.collections(), vec!["people"]);
        assert_eq!(store.history("people", "guest"), vec![1, 3]);
        assert_eq!(
            &*store.get_doc("people", "pooja").unwrap(),
            b"Pooja Gosika, founder"
        );
        store.verify().unwrap();
    }
}

#[test]
fn records_written_after_the_checkpoint_are_verified_and_indexed() {
    let path = checkpointed("ckpt-after");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "later", b"after the checkpoint")
        .unwrap();
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.keys("people"), vec!["later", "pooja"]);
    // A change after the checkpoint is still caught.
    edit_entries(&path, |e| {
        let last = e.iter().filter(|x| x["type"] == "record").count() - 1;
        let i = nth_of(e, "record", last);
        e[i]["author"] = e[nth_of(e, "signer", 0)]["public_key"].clone();
        e[i]["signature"] = "00".repeat(64).into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn a_changed_log_makes_the_checkpoint_useless() {
    let path = checkpointed("ckpt-changed");
    // Altering a record the checkpoint covers changes the log, so open checks everything.
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 0);
        e[i]["signature"] = "00".repeat(64).into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn a_damaged_or_foreign_checkpoint_is_ignored() {
    let path = checkpointed("ckpt-damaged");
    let other = checkpointed("ckpt-other");
    fs::copy(checkpoint_path(&other), checkpoint_path(&path)).unwrap();
    assert_eq!(
        common::open(&path, PASSWORD).unwrap().keys("people"),
        vec!["pooja"]
    );
    fs::write(checkpoint_path(&path), b"not a checkpoint").unwrap();
    assert_eq!(
        common::open(&path, PASSWORD).unwrap().keys("people"),
        vec!["pooja"]
    );
}

#[test]
fn a_rewritten_file_ignores_its_old_checkpoint() {
    let path = checkpointed("ckpt-rewritten");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.change_password(b"Pooja-Gosika-new-pass-77").unwrap();
    drop(s);
    let s = common::open(&path, b"Pooja-Gosika-new-pass-77").unwrap();
    assert_eq!(s.keys("people"), vec!["pooja"]);
    s.verify().unwrap();
}

#[test]
fn a_full_check_compares_the_checkpoint_with_the_records() {
    use vathidb::store::CheckpointCheck;
    let path = checkpointed("ckpt-full-check");
    let mut s = open_full(&path);
    assert_eq!(s.check_checkpoint().unwrap(), CheckpointCheck::Matches(5));
    let pooja = s.owner_identity();
    s.put(&pooja, b"after the checkpoint").unwrap();
    assert_eq!(s.check_checkpoint().unwrap(), CheckpointCheck::Matches(5));
    fs::write(checkpoint_path(&path), b"not a checkpoint").unwrap();
    assert_eq!(s.check_checkpoint().unwrap(), CheckpointCheck::Unreadable);
    fs::remove_file(checkpoint_path(&path)).unwrap();
    assert_eq!(s.check_checkpoint().unwrap(), CheckpointCheck::Missing);
}

/// Sizes of the log and checkpoint after Pooja inserts one document with `key`.
fn sizes_with_key(name: &str, key: &str) -> (u64, u64) {
    let path = tmp(name);
    let _ = fs::remove_file(checkpoint_path(&path));
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", key, b"Pooja Gosika").unwrap();
    s.checkpoint().unwrap();
    drop(s);
    let size = |p: &std::path::Path| fs::metadata(p).unwrap().len();
    (size(&path), size(&checkpoint_path(&path)))
}

#[test]
fn checkpoint_size_does_not_reveal_document_key_length() {
    let (log_short, ckpt_short) = sizes_with_key("ckpt-key-short", "p");
    let (log_long, ckpt_long) = sizes_with_key("ckpt-key-long", &"Pooja Gosika ".repeat(10));
    assert_eq!(log_short, log_long);
    assert_eq!(ckpt_short, ckpt_long);
}
