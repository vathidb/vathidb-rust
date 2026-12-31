//! Records drop their signatures from memory once checked; a full verify and a rewrite read
//! them back from the file.

mod common;

use common::{PASSWORD, open, tmp};

#[test]
fn verify_reads_dropped_signatures_back_from_the_file() {
    let path = tmp("lean-verify");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    s.batch(|b| {
        b.put(&pooja, b"Pooja Gosika")?;
        b.put(&pooja, b"Pooja again")
    })
    .unwrap();
    s.verify().unwrap();
    let s = open(&path, PASSWORD).unwrap();
    s.verify().unwrap();
    assert_eq!(&s.get(2).unwrap()[..], b"Pooja again");
}

#[test]
fn a_rewrite_keeps_every_signature() {
    let path = tmp("lean-rewrite");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"after the rotation").unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    s.verify().unwrap();
    assert_eq!(&s.get(1).unwrap()[..], b"Pooja Gosika");
}

#[test]
fn verify_fails_when_the_file_no_longer_holds_the_records() {
    let (path, other) = (tmp("lean-replaced"), tmp("lean-other"));
    for p in [&path, &other] {
        let mut s = open(p, PASSWORD).unwrap();
        let pooja = s.owner_identity();
        s.put(&pooja, b"Pooja").unwrap();
    }
    let s = open(&path, PASSWORD).unwrap();
    std::fs::copy(&other, &path).unwrap();
    assert!(s.verify().is_err());
}

#[test]
fn a_reader_still_reads_after_the_file_is_rewritten() {
    let path = tmp("lean-reader-rewrite");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    let reader = s.reader();
    s.rotate_keys(PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"after the rotation").unwrap();
    assert_eq!(&reader.snapshot().get(1).unwrap()[..], b"Pooja Gosika");
    assert_eq!(&s.get(1).unwrap()[..], b"Pooja Gosika");
}
