//! Batches: many records, one commit; all of them are kept or none.

mod common;

use std::fs;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, tmp};
use vathidb::store::FileAnchor;
use vathidb::{KdfParams, Store, VathiDbError};

fn commits(path: &std::path::Path) -> usize {
    read_entries(path)
        .iter()
        .filter(|e| e["type"] == "commit")
        .count()
}

#[test]
fn a_batch_is_saved_with_one_commit() {
    let path = tmp("batch-one-commit");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"before the batch").unwrap();
    let before = commits(&path);
    let ids = s
        .batch(|b| {
            let a = b.insert(&pooja, "people", "pooja", b"Pooja")?;
            b.update(&pooja, "people", "pooja", b"Pooja Gosika")?;
            assert_eq!(&*b.get_doc("people", "pooja")?, b"Pooja Gosika");
            let c = b.put(&pooja, b"a plain record")?;
            Ok((a, c))
        })
        .unwrap();
    assert_eq!(ids, (1, 3));
    assert_eq!(commits(&path), before + 1);
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 4);
    assert_eq!(&*s.get_doc("people", "pooja").unwrap(), b"Pooja Gosika");
    s.verify().unwrap();
}

#[test]
fn a_failed_batch_leaves_the_store_and_the_file_unchanged() {
    let path = tmp("batch-failed");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", b"Pooja").unwrap();
    let file = fs::read(&path).unwrap();
    let err = s.batch(|b| {
        b.insert(&pooja, "people", "guest", b"a guest")?;
        b.put(&pooja, b"a plain record")?;
        b.insert(&pooja, "people", "pooja", b"already there")
    });
    assert!(matches!(err, Err(VathiDbError::DocumentExists { .. })));
    assert_eq!(fs::read(&path).unwrap(), file);
    assert_eq!(s.len(), 1);
    assert_eq!(s.keys("people"), vec!["pooja"]);
    // The store still writes normally after a failed batch.
    s.insert(&pooja, "people", "guest", b"a guest").unwrap();
    drop(s);
    assert_eq!(
        common::open(&path, PASSWORD).unwrap().keys("people"),
        vec!["guest", "pooja"]
    );
}

#[test]
fn a_batch_cut_off_before_its_commit_is_dropped_on_open() {
    let path = tmp("batch-torn");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"kept").unwrap();
    s.batch(|b| {
        for i in 0..5 {
            b.put(&pooja, format!("batch {i}").as_bytes())?;
        }
        Ok(())
    })
    .unwrap();
    drop(s);
    // A crash before the batch's commit reached the disk.
    edit_entries(&path, |e| {
        e.pop();
    });
    let mut s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 1);
    s.put(&pooja, b"after the crash").unwrap();
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 2);
    s.verify().unwrap();
}

#[test]
fn a_batch_updates_the_anchor_and_an_empty_batch_writes_nothing() {
    let path = tmp("batch-anchor");
    let anchors = tmp("batch-anchor-dir");
    let _ = fs::remove_dir_all(&anchors);
    let open = || {
        Store::options()
            .kdf(KdfParams::MINIMUM)
            .anchor(FileAnchor::new(&anchors))
            .open(&path, PASSWORD)
    };
    let mut s = open().unwrap();
    let pooja = s.owner_identity();
    s.batch(|b| {
        b.put(&pooja, b"one")?;
        b.put(&pooja, b"two")
    })
    .unwrap();
    let file = fs::read(&path).unwrap();
    s.batch(|_| Ok(())).unwrap();
    assert_eq!(fs::read(&path).unwrap(), file);
    drop(s);
    assert_eq!(open().unwrap().len(), 2);
}

#[test]
fn a_failed_batch_puts_back_each_collection_it_changed_and_no_other() {
    let path = tmp("batch-collections");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", br#"{"city": "Hyderabad"}"#)
        .unwrap();
    s.insert(&pooja, "notes", "one", br#"{"text": "kept"}"#)
        .unwrap();
    s.create_index("people", "city").unwrap();
    let failed = s.batch(|b| {
        b.insert(&pooja, "people", "gosika", br#"{"city": "Chennai"}"#)?;
        b.insert(&pooja, "places", "new", b"{}")?;
        b.insert(&pooja, "people", "pooja", b"{}")
    });
    assert!(failed.is_err());
    assert_eq!(s.keys("people"), ["pooja"]);
    assert!(s.keys("places").is_empty());
    assert_eq!(s.keys("notes"), ["one"]);
    let city = vathidb::query::Filter::Eq("city".into(), serde_json::json!("Chennai"));
    let found = s
        .find(&vathidb::query::Query::new("people").filter(city))
        .unwrap();
    assert!(found.is_empty());
}
