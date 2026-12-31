//! Rollback protection: restoring an older copy or a different history must be refused.

mod common;

use std::path::{Path, PathBuf};

use common::{PASSWORD, tmp};
use vathidb::{FileAnchor, KdfParams, Store, VathiDbError};

fn anchor_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vathidb-anchors-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn open(db: &Path, anchors: &Path) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(FileAnchor::new(anchors))
        .open(db, PASSWORD)
}

fn put(db: &Path, anchors: &Path, text: &[u8]) {
    let mut s = open(db, anchors).unwrap();
    let me = s.owner_identity();
    s.put(&me, text).unwrap();
}

#[test]
fn reopening_and_growing_is_fine() {
    let (db, anchors) = (tmp("rb-grow"), anchor_dir("grow"));
    put(&db, &anchors, b"a");
    put(&db, &anchors, b"b");
    assert_eq!(open(&db, &anchors).unwrap().len(), 2);
}

#[test]
fn restoring_an_older_copy_is_detected() {
    let (db, anchors) = (tmp("rb-old"), anchor_dir("old"));
    put(&db, &anchors, b"a");
    let old = std::fs::read(&db).unwrap();
    put(&db, &anchors, b"b");
    std::fs::write(&db, old).unwrap();
    let result = open(&db, &anchors);
    assert!(matches!(
        result,
        Err(VathiDbError::RolledBack {
            anchored: 2,
            found: 1
        })
    ));
}

#[test]
fn a_different_history_is_detected() {
    let (db, anchors) = (tmp("rb-fork"), anchor_dir("fork"));
    put(&db, &anchors, b"a");
    let old = std::fs::read(&db).unwrap();
    put(&db, &anchors, b"b");
    // Restore the old copy and write a different second record without the anchor.
    std::fs::write(&db, old).unwrap();
    let mut s = common::open(&db, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"forged").unwrap();
    assert!(matches!(
        open(&db, &anchors),
        Err(VathiDbError::HistoryMismatch(1))
    ));
}

#[test]
fn edited_anchor_is_rejected() {
    let (db, anchors) = (tmp("rb-edit"), anchor_dir("edit"));
    put(&db, &anchors, b"a");
    put(&db, &anchors, b"b");
    let file = std::fs::read_dir(&anchors)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replace("\"count\":2", "\"count\":1")).unwrap();
    assert!(matches!(
        open(&db, &anchors),
        Err(VathiDbError::AnchorTampered)
    ));
}
