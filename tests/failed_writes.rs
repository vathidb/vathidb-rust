//! Writes that reach the disk but fail afterwards leave the open store matching the file.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{PASSWORD, tmp};
use vathidb::store::{RealDisk, Storage};
use vathidb::{Anchor, KdfParams, Store, VathiDbError};

/// An anchor whose saves fail while `failing` is set.
#[derive(Clone, Default)]
struct FlakyAnchor {
    failing: Arc<AtomicBool>,
}

impl Anchor for FlakyAnchor {
    fn load(&self, _salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        Ok(None)
    }

    fn save(&self, _salt: &[u8], _data: &str) -> Result<(), VathiDbError> {
        match self.failing.load(Ordering::SeqCst) {
            true => Err(std::io::Error::other("anchor unavailable").into()),
            false => Ok(()),
        }
    }
}

#[test]
fn a_document_on_disk_is_in_the_index_after_the_anchor_update_fails() {
    let path = tmp("failed-anchor-doc");
    let anchor = FlakyAnchor::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor.clone())
        .open(&path, PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    anchor.failing.store(true, Ordering::SeqCst);
    assert!(
        s.insert(&pooja, "people", "pooja", b"Pooja Gosika")
            .is_err()
    );
    anchor.failing.store(false, Ordering::SeqCst);
    assert_eq!(*s.get_doc("people", "pooja").unwrap(), b"Pooja Gosika");
    assert!(matches!(
        s.insert(&pooja, "people", "pooja", b"again"),
        Err(VathiDbError::DocumentExists { .. })
    ));
    drop(s);
    assert_eq!(common::open(&path, PASSWORD).unwrap().len(), 1);
}

/// The real disk, but syncs fail while `failing` is set.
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
        match self.failing.load(Ordering::SeqCst) {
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

#[test]
fn a_failed_sync_does_not_turn_later_writes_into_conflicts() {
    let path = tmp("failed-sync");
    let disk = FlakySync::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(&path, PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"first").unwrap();
    disk.failing.store(true, Ordering::SeqCst);
    // The sync fails, so the write is made again as a new file, synced, and succeeds.
    s.put(&pooja, b"second").unwrap();
    disk.failing.store(false, Ordering::SeqCst);
    assert_eq!(s.len(), 2);
    s.put(&pooja, b"third").unwrap();
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"second");
    assert_eq!(*s.get(2).unwrap(), b"third");
}
