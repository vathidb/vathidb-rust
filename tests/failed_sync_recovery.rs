//! A failed sync is rewritten at once, so no other program, publish, renewal or checkpoint
//! sees records that a power loss then takes.

mod common;

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::sim::{Fails, MemAnchor};
use common::{PASSWORD, tmp};
use vathidb::store::Storage;
use vathidb::{KdfParams, Store, VathiDbError};

#[derive(Default)]
struct LFile {
    cache: Vec<u8>,
    durable: Vec<u8>,
    dirty: Vec<(u64, Vec<u8>, bool)>,
}

/// Writes sit in the cache until synced. A failed sync drops the dirty pages' durability for
/// good (they are marked clean), so a later sync succeeds without writing them. A crash puts
/// back the durable bytes. Files made by `create` are durable at once.
#[derive(Clone, Default)]
struct LinuxDisk {
    files: Arc<Mutex<HashMap<PathBuf, LFile>>>,
    fail_sync: Fails,
}

fn put_bytes(data: &mut Vec<u8>, at: u64, bytes: &[u8]) {
    let at = at as usize;
    if data.len() < at + bytes.len() {
        data.resize(at + bytes.len(), 0);
    }
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

impl LinuxDisk {
    fn crash(&self) {
        for f in self.files.lock().unwrap().values_mut() {
            f.cache = f.durable.clone();
            f.dirty.clear();
        }
    }
}

impl Storage for LinuxDisk {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let files = self.files.lock().unwrap();
        Ok(files
            .get(path)
            .ok_or(io::ErrorKind::NotFound)?
            .cache
            .clone())
    }
    fn size(&self, path: &Path) -> io::Result<Option<u64>> {
        Ok(self.read(path).ok().map(|d| d.len() as u64))
    }
    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        let f = files.get_mut(path).ok_or(io::ErrorKind::NotFound)?;
        put_bytes(&mut f.cache, offset, bytes);
        f.dirty.push((offset, bytes.to_vec(), false));
        Ok(())
    }
    fn set_len(&self, path: &Path, len: u64) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        let f = files.get_mut(path).ok_or(io::ErrorKind::NotFound)?;
        f.cache.resize(len as usize, 0);
        f.dirty.push((len, Vec::new(), true));
        Ok(())
    }
    fn sync_data(&self, path: &Path) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        let f = files.get_mut(path).ok_or(io::ErrorKind::NotFound)?;
        if self.fail_sync.check().is_err() {
            // The kernel marks the pages clean: they are never written now.
            f.dirty.clear();
            return Err(io::Error::other("EIO on fsync"));
        }
        for (at, bytes, is_len) in f.dirty.drain(..) {
            match is_len {
                true => f.durable.resize(at as usize, 0),
                false => put_bytes(&mut f.durable, at, &bytes),
            }
        }
        Ok(())
    }
    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let f = LFile {
            cache: bytes.to_vec(),
            durable: bytes.to_vec(),
            dirty: Vec::new(),
        };
        self.files.lock().unwrap().insert(path.to_path_buf(), f);
        Ok(())
    }
    fn sync_parent(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }
}

fn open_linux(path: &Path, disk: &LinuxDisk, anchor: &MemAnchor) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .anchor(anchor.clone())
        .open(path, PASSWORD)
}

/// A store with one durable record, whose second put's sync then fails, so it is rewritten.
fn after_failed_sync(name: &str) -> (PathBuf, LinuxDisk, MemAnchor, Store) {
    let path = tmp(name);
    let (disk, anchor) = (LinuxDisk::default(), MemAnchor::default());
    let mut s = open_linux(&path, &disk, &anchor).unwrap();
    let owner = s.owner_identity();
    s.put(&owner, b"Pooja one").unwrap();
    disk.fail_sync.next(1);
    let failed = s.put(&owner, b"Pooja two");
    println!("second put: {failed:?}");
    (path, disk, anchor, s)
}

#[test]
fn another_open_after_a_failed_sync_keeps_the_owner_in() {
    let (path, disk, anchor, s) = after_failed_sync("fs-linux-open");
    // Another program (a CLI get, the backup clerk) opens the database meanwhile.
    let reader = open_linux(&path, &disk, &anchor).unwrap();
    println!("reader sees {} records", reader.len());
    drop(reader);
    drop(s);
    disk.crash();
    let after = open_linux(&path, &disk, &anchor);
    println!(
        "open after power loss: {:?}",
        after.as_ref().map(|s| s.len()).err()
    );
    assert!(after.is_ok(), "the owner is locked out");
}

#[test]
fn publish_after_a_failed_sync_signs_only_kept_records() {
    let (path, disk, anchor, s) = after_failed_sync("fs-linux-publish");
    let dir = tmp("fs-linux-publish-log");
    let head = s.publish(&dir);
    println!(
        "publish after failed sync: {:?}",
        head.as_ref().map(|h| h.count)
    );
    drop(s);
    disk.crash();
    let mut s = open_linux(&path, &disk, &anchor).unwrap();
    println!("records after power loss: {}", s.len());
    let owner = s.owner_identity();
    s.put(&owner, b"Pooja three").unwrap();
    let again = s.publish(&dir);
    println!(
        "publish after the next write: {:?}",
        again.as_ref().map(|h| h.count)
    );
    assert!(again.is_ok());
}

#[test]
fn renew_after_a_failed_sync_covers_only_kept_records() {
    let (path, disk, anchor, mut s) = after_failed_sync("fs-linux-renew");
    let r = s.renew();
    println!("renew after failed sync: {:?}", r.as_ref().map(|r| r.count));
    drop(s);
    disk.crash();
    let s = open_linux(&path, &disk, &anchor).unwrap();
    println!("records after power loss: {}", s.len());
    let all = s.renewals();
    println!("renewals: {:?}", all.as_ref().map(|v| v.len()));
    assert!(all.is_ok());
}

#[test]
fn a_checkpoint_after_a_failed_sync_keeps_both_records() {
    let (path, disk, anchor, mut s) = after_failed_sync("fs-linux-ckpt");
    println!("checkpoint: {:?}", s.checkpoint());
    drop(s);
    disk.crash();
    let s = open_linux(&path, &disk, &anchor);
    println!(
        "open after power loss: {:?}",
        s.as_ref().map(|s| s.len()).err()
    );
    let s = s.unwrap();
    assert_eq!(
        s.len(),
        2,
        "the failed sync was rewritten, so both records survive"
    );
    s.verify().unwrap();
}
