//! A write that rewrites the file, such as one whose sync failed, drops the checkpoint.
//! The new one is made only after the write's document change is indexed, so reopening keeps it.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{PASSWORD, tmp};
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store};

#[derive(Clone, Default)]
struct FlakySync {
    failing: Arc<AtomicBool>,
}

impl Storage for FlakySync {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(path)
    }
    fn size(&self, path: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(path)
    }
    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
        RealDisk.write_at(path, offset, bytes)
    }
    fn set_len(&self, path: &Path, len: u64) -> io::Result<()> {
        RealDisk.set_len(path, len)
    }
    fn sync_data(&self, path: &Path) -> io::Result<()> {
        // Fails once, then works again.
        match self.failing.swap(false, Ordering::SeqCst) {
            true => Err(io::Error::other("sync failed")),
            false => RealDisk.sync_data(path),
        }
    }
    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        RealDisk.create(path, bytes)
    }
    fn sync_parent(&self, path: &Path) -> io::Result<()> {
        RealDisk.sync_parent(path)
    }
}

fn open(path: &Path, disk: &FlakySync) -> Store {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(path, PASSWORD)
        .unwrap()
}

/// A store whose next write's sync fails once, so that write rewrites the file.
fn after_failed_sync(
    name: &str,
    first: impl FnOnce(&mut Store),
) -> (Store, FlakySync, std::path::PathBuf) {
    let path = tmp(name);
    let disk = FlakySync::default();
    let mut s = open(&path, &disk);
    first(&mut s);
    s.checkpoint().unwrap();
    disk.failing.store(true, Ordering::SeqCst);
    (s, disk, path)
}

fn checkpoint_matches(path: &Path) {
    let full = Store::options()
        .kdf(KdfParams::MINIMUM)
        .full_verify(true)
        .open(path, PASSWORD);
    let check = full.unwrap().check_checkpoint().unwrap();
    assert!(format!("{check:?}").starts_with("Matches"), "{check:?}");
}

#[test]
fn a_document_inserted_by_a_rewrite_is_there_after_reopen() {
    let (mut s, disk, path) = after_failed_sync("rewrite-insert", |s| {
        s.put(&s.owner_identity(), b"first").unwrap();
    });
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", b"{\"name\":\"Pooja Gosika\"}")
        .unwrap();
    drop(s);
    let s = open(&path, &disk);
    assert_eq!(s.keys("people"), vec!["pooja".to_owned()]);
    assert!(s.get_doc("people", "pooja").is_ok());
    checkpoint_matches(&path);
}

#[test]
fn a_document_deleted_by_a_rewrite_stays_deleted_after_reopen() {
    let (mut s, disk, path) = after_failed_sync("rewrite-delete", |s| {
        let pooja = s.owner_identity();
        s.insert(&pooja, "people", "pooja", b"{\"name\":\"Pooja Gosika\"}")
            .unwrap();
    });
    s.delete(&s.owner_identity(), "people", "pooja").unwrap();
    drop(s);
    let s = open(&path, &disk);
    assert!(s.keys("people").is_empty());
    assert_eq!(s.history("people", "pooja").len(), 2);
    checkpoint_matches(&path);
}
