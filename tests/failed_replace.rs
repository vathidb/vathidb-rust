//! A file replacement that fails part way never locks anyone out or loses a key.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{PASSWORD, tmp};
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store, VathiDbError};

const NEW_PASSWORD: &[u8] = b"Vx4-brisk-Comet-harbor-88";

/// A switch shared with the test.
#[derive(Clone, Default)]
struct Flag(Arc<AtomicBool>);

impl Flag {
    fn set(&self, on: bool) {
        self.0.store(on, Ordering::SeqCst);
    }

    fn check(&self) -> io::Result<()> {
        match self.0.load(Ordering::SeqCst) {
            true => Err(io::Error::other("disk failed")),
            false => Ok(()),
        }
    }
}

/// The real disk, except that replacing a file or syncing its folder can be made to fail.
#[derive(Clone, Default)]
struct FlakyReplace {
    create: Flag,
    parent: Flag,
}

impl Storage for FlakyReplace {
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
        RealDisk.sync_data(path)
    }
    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.create.check()?;
        RealDisk.create(path, bytes)
    }
    fn sync_parent(&self, path: &Path) -> io::Result<()> {
        self.parent.check()?;
        RealDisk.sync_parent(path)
    }
}

fn open(path: &Path, disk: &FlakyReplace) -> Store {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(path, PASSWORD)
        .unwrap()
}

#[test]
fn a_failed_rotation_leaves_the_old_recovery_key_working() {
    let path = tmp("replace-rotate");
    let disk = FlakyReplace::default();
    let mut s = open(&path, &disk);
    let pooja = s.owner_identity();
    s.put(&pooja, b"first").unwrap();
    let recovery = s.add_recovery_key().unwrap();
    disk.create.set(true);
    assert!(s.rotate_keys(PASSWORD).is_err());
    disk.create.set(false);
    // The failed rotation returned no new recovery key, so the old one must still open the file.
    s.put(&s.owner_identity(), b"second").unwrap();
    drop(s);
    let opened = Store::options()
        .kdf(KdfParams::MINIMUM)
        .open_with_recovery_key(&path, &recovery);
    assert!(opened.is_ok(), "{:?}", opened.err());
}

#[test]
fn a_failed_first_write_to_an_old_file_does_not_make_the_retried_record_unreadable() {
    let path = tmp("replace-upgrade");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let disk = FlakyReplace::default();
    let mut s = Store::options()
        .storage(disk.clone())
        .open(&path, b"fixture-pw")
        .unwrap();
    let pooja = s.owner_identity();
    disk.create.set(true);
    assert!(s.put(&pooja, b"Pooja").is_err());
    disk.create.set(false);
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let kept = s.get(1).map(|d| d.to_vec());
    drop(s);
    let s = Store::options().open(&path, b"fixture-pw").unwrap();
    assert_eq!(kept.ok().as_deref(), Some(&b"Pooja Gosika"[..]));
    assert_eq!(*s.get(0).unwrap(), b"made by format v4");
    assert_eq!(*s.get(1).unwrap(), b"Pooja Gosika");
}

#[test]
fn a_failed_directory_sync_after_a_password_change_does_not_corrupt_later_writes() {
    let path = tmp("replace-passwd");
    let disk = FlakyReplace::default();
    let mut s = open(&path, &disk);
    let pooja = s.owner_identity();
    s.put(&pooja, b"first").unwrap();
    disk.parent.set(true);
    assert!(s.change_password(NEW_PASSWORD).is_err());
    disk.parent.set(false);
    // Either the write is refused, or it is saved and the file still opens.
    let wrote = s.put(&pooja, b"second").is_ok();
    drop(s);
    let reopened = [PASSWORD, NEW_PASSWORD]
        .into_iter()
        .find_map(|p| common::open(&path, p).ok());
    let s = reopened.expect("the file opens with the old or the new password");
    assert_eq!(*s.get(0).unwrap(), b"first");
    assert_eq!(s.len(), if wrote { 2 } else { 1 });
}

#[test]
fn a_stale_writer_after_a_same_length_rewrite_gets_conflict() {
    let path = tmp("same-length");
    let mut a = common::open(&path, PASSWORD).unwrap();
    let pooja = a.owner_identity();
    a.put(&pooja, b"first").unwrap();
    let mut b = common::open(&path, PASSWORD).unwrap();
    let before = std::fs::metadata(&path).unwrap().len();
    b.change_password(NEW_PASSWORD).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), before);
    let stale = a.put(&pooja, b"stale write by Pooja");
    let reopened = common::open(&path, NEW_PASSWORD).map(|_| ());
    let refused = matches!(stale, Err(VathiDbError::Conflict));
    assert!(
        refused,
        "write result {stale:?}, reopen result {reopened:?}"
    );
}

#[test]
fn a_failed_rotation_of_an_old_file_can_be_tried_again() {
    let path = tmp("replace-rotate-old");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let disk = FlakyReplace::default();
    let mut s = Store::options()
        .storage(disk.clone())
        .open(&path, b"fixture-pw")
        .unwrap();
    let owner = s.owner_identity().public_key();
    disk.create.set(true);
    assert!(s.rotate_keys(b"fixture-pw").is_err());
    assert_eq!(s.owner_identity().public_key(), owner, "nothing changed");
    disk.create.set(false);
    s.rotate_keys(b"fixture-pw").unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    let s = Store::options().open(&path, b"fixture-pw").unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v4");
    assert_eq!(*s.get(1).unwrap(), b"Pooja Gosika");
}

#[test]
fn a_rotation_whose_folder_sync_fails_keeps_the_saved_keys() {
    let path = tmp("replace-rotate-sync");
    let disk = FlakyReplace::default();
    let mut s = open(&path, &disk);
    let pooja = s.owner_identity();
    s.put(&pooja, b"first").unwrap();
    disk.parent.set(true);
    assert!(s.rotate_keys(PASSWORD).is_err());
    disk.parent.set(false);
    // The file holds the new keys, so memory must too.
    let pooja = s.owner_identity();
    s.put(&pooja, b"second").unwrap();
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"first");
    assert_eq!(*s.get(1).unwrap(), b"second");
}
