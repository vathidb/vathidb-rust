//! QA: with an anchor, an older copy is refused and a damaged anchor is an explicit error.

mod common;

use std::path::{Path, PathBuf};

use common::qa::{frame_starts, sweep};
use common::{PASSWORD, tmp};
use vathidb::{FileAnchor, KdfParams, Store, VathiDbError};

fn anchor_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vathidb-qa-anchor-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn open(db: &Path, anchors: &Path) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(FileAnchor::new(anchors))
        .open(db, PASSWORD)
}

/// A database with records "first" and "second" written with an anchor; returns the old copy.
fn anchored(name: &str) -> (PathBuf, PathBuf, Vec<u8>) {
    let (db, anchors) = (tmp(name), anchor_dir(name));
    let mut s = open(&db, &anchors).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"first").unwrap();
    let old = std::fs::read(&db).unwrap();
    s.put(&pooja, b"second").unwrap();
    (db, anchors, old)
}

fn anchor_file(anchors: &Path) -> PathBuf {
    let entry = std::fs::read_dir(anchors).unwrap().next().unwrap();
    entry.unwrap().path()
}

fn rolled_back(r: Result<Store, VathiDbError>) -> bool {
    matches!(
        r,
        Err(VathiDbError::RolledBack {
            anchored: 2,
            found: 1
        })
    )
}

#[test]
fn an_older_copy_is_rolled_back() {
    let (db, anchors, old) = anchored("qa-anchor-old");
    std::fs::write(&db, old).unwrap();
    assert!(rolled_back(open(&db, &anchors)));
}

#[test]
fn a_file_cut_back_to_an_earlier_commit_is_rolled_back() {
    let (db, anchors, _) = anchored("qa-anchor-cut");
    let bytes = std::fs::read(&db).unwrap();
    std::fs::write(&db, &bytes[..frame_starts(&bytes)[6]]).unwrap();
    assert!(rolled_back(open(&db, &anchors)));
}

#[test]
fn a_flip_in_the_last_commit_is_reported_as_corruption() {
    let (db, anchors, _) = anchored("qa-anchor-flip");
    let mut bytes = std::fs::read(&db).unwrap();
    let last = bytes.len() - 5;
    bytes[last] ^= 1;
    std::fs::write(&db, &bytes).unwrap();
    assert!(matches!(open(&db, &anchors), Err(VathiDbError::Corrupt(_))));
}

#[test]
fn damaged_anchor_files_are_explicit_errors() {
    let (db, anchors, _) = anchored("qa-anchor-junk");
    let file = anchor_file(&anchors);
    let good = std::fs::read(&file).unwrap();
    let cases: [&[u8]; 5] = [b"", b"{", &good[..good.len() / 2], b"\xff\xfe\x00", b"null"];
    for case in cases {
        std::fs::write(&file, case).unwrap();
        assert!(open(&db, &anchors).is_err(), "accepted {case:?}");
    }
}

#[test]
fn another_databases_anchor_is_rejected() {
    let (db, anchors, _) = anchored("qa-anchor-other-a");
    let (_, other, _) = anchored("qa-anchor-other-b");
    std::fs::copy(anchor_file(&other), anchor_file(&anchors)).unwrap();
    assert!(matches!(
        open(&db, &anchors),
        Err(VathiDbError::AnchorTampered)
    ));
}

/// Changing the case of a hex digit keeps the same value, so that flip may be accepted.
fn same_value(a: u8, b: u8) -> bool {
    a.is_ascii_hexdigit() && a.eq_ignore_ascii_case(&b)
}

#[test]
fn every_byte_flip_in_the_anchor_is_an_error() {
    let (db, anchors, _) = anchored("qa-anchor-flips");
    let good = std::fs::read(anchor_file(&anchors)).unwrap();
    let positions: Vec<usize> = (0..good.len()).collect();
    let db_bytes = std::fs::read(&db).unwrap();
    let results = sweep("qa-anchor-flips-run", &positions, |path, i| {
        // Each thread has its own database copy and anchor directory.
        let dir = path.with_extension("anchors");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(path, &db_bytes).unwrap();
        let mut bad = good.clone();
        bad[i] ^= 1 << (i % 8);
        std::fs::write(dir.join(anchor_file(&anchors).file_name().unwrap()), &bad).unwrap();
        let accepted = open(path, &dir).is_ok();
        accepted && !same_value(good[i], bad[i])
    });
    let accepted: Vec<usize> = results.iter().filter(|r| r.1).map(|r| r.0).collect();
    assert!(
        accepted.is_empty(),
        "flips at {accepted:?} of {}",
        good.len()
    );
}

#[test]
fn a_missing_anchor_is_treated_as_first_use() {
    // Documented: with no anchor yet there is nothing to compare, so the open succeeds.
    let (db, anchors, old) = anchored("qa-anchor-missing");
    std::fs::remove_file(anchor_file(&anchors)).unwrap();
    std::fs::write(&db, old).unwrap();
    assert_eq!(open(&db, &anchors).unwrap().len(), 1);
}

#[test]
fn an_older_copy_from_before_slh_was_enabled_is_rolled_back() {
    let (db, anchors, _) = anchored("qa-anchor-slh");
    let before = std::fs::read(&db).unwrap();
    let mut s = open(&db, &anchors).unwrap();
    let pooja = s.owner_identity();
    s.enable_slh(&pooja).unwrap();
    drop(s);
    std::fs::write(&db, before).unwrap();
    let s = open(&db, &anchors);
    assert!(
        s.is_err(),
        "older copy opened; SLH-DSA still required: {}",
        {
            let s = s.unwrap();
            s.slh_enabled(&s.owner_identity().public_key())
        }
    );
}

#[test]
fn reopening_an_unchanged_file_from_before_hybrid_signing_is_not_a_rollback() {
    for fixture in ["v1.json", "v2.json", "v3.log"] {
        let path = tmp(&format!("anchor-reopen-{fixture}"));
        let dir = tmp(&format!("anchor-reopen-dir-{fixture}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::copy(format!("tests/fixtures/{fixture}"), &path).unwrap();
        for _ in 0..2 {
            vathidb::Store::options()
                .anchor(vathidb::FileAnchor::new(&dir))
                .open(&path, b"fixture-pw")
                .unwrap_or_else(|e| panic!("{fixture}: {e}"));
        }
    }
}

/// A folder anchor that counts its saves.
struct Counting(FileAnchor, std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl vathidb::Anchor for Counting {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        self.0.load(salt)
    }
    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.0.save(salt, data)
    }
}

#[test]
fn opening_an_unchanged_database_leaves_its_anchor_alone() {
    let (db, dir) = (tmp("qa-anchor-unchanged"), anchor_dir("unchanged"));
    let mut s = open(&db, &dir).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    let saves = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..2 {
        let anchor = Counting(FileAnchor::new(&dir), saves.clone());
        let s = Store::options()
            .kdf(KdfParams::MINIMUM)
            .anchor(anchor)
            .open(&db, PASSWORD)
            .unwrap();
        assert_eq!(s.len(), 1);
    }
    assert_eq!(saves.load(std::sync::atomic::Ordering::SeqCst), 0);
}
