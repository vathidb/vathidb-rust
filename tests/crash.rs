//! Crash safety: interrupted writes never corrupt committed data.

mod common;

use std::fs::OpenOptions;
use std::io::Write;

use common::{PASSWORD, tmp, two_records};
use vathidb::VathiDbError;

fn append_raw(path: &std::path::Path, bytes: &[u8]) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

#[test]
fn a_torn_write_at_the_end_is_ignored_and_the_next_write_repairs_it() {
    let path = two_records("crash-torn");
    // A frame header promising 200 bytes, followed by only a few: a crash mid-write.
    append_raw(&path, &[200, 0, 0, 0, 1, 2, 3, 4, b'{', b'"']);
    let mut s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 2);
    let me = s.owner_identity();
    s.put(&me, b"third").unwrap();
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 3);
    assert_eq!(*s.get(2).unwrap(), b"third");
}

#[test]
fn entries_without_a_commit_are_not_part_of_the_database() {
    let path = two_records("crash-uncommitted");
    let mut entries = common::log::read_entries(&path);
    let last_record = entries[common::log::nth_of(&entries, "record", 1)].clone();
    // A record that made it to disk, but whose commit never did.
    entries.push(last_record);
    common::log::write_entries(&path, &entries);
    assert_eq!(common::open(&path, PASSWORD).unwrap().len(), 2);
}

#[test]
fn corruption_before_the_end_is_an_error() {
    let path = two_records("crash-corrupt");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[20] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::Corrupt(_))
    ));
}

#[test]
fn put_appends_instead_of_rewriting_the_file() {
    let path = tmp("crash-append");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"first").unwrap();
    let before = std::fs::read(&path).unwrap();
    s.put(&me, b"second").unwrap();
    let after = std::fs::read(&path).unwrap();
    assert!(after.len() > before.len());
    assert_eq!(&after[..before.len()], &before[..]);
}
