//! Keyring marks: only the owner's count, a keyring change and its mark go under one lock, and
//! a mark a failed call left out is written by the next one, so an old keyring is always caught.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use common::{PASSWORD, tmp};
use vathidb::signing::Identity;
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store, VathiDbError};

const MARK: &[u8] = b"vathidb keyring mark v1\0";

/// How many of the next calls of one kind fail.
#[derive(Clone, Default)]
struct Fails(Arc<AtomicU32>);

impl Fails {
    fn next(&self, n: u32) {
        self.0.store(n, Ordering::SeqCst);
    }
    fn check(&self) -> io::Result<()> {
        let left = self.0.load(Ordering::SeqCst);
        if left == 0 {
            return Ok(());
        }
        self.0.store(left - 1, Ordering::SeqCst);
        Err(io::Error::other("injected"))
    }
}

/// The real disk, with failures on demand for each kind of call.
#[derive(Clone, Default)]
struct Flaky {
    write: Fails,
    sync: Fails,
    create: Fails,
    parent: Fails,
}

impl Storage for Flaky {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(path)
    }
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        RealDisk.read_at(path, offset, len)
    }
    fn size(&self, path: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(path)
    }
    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.write.check()?;
        RealDisk.write_at(path, offset, bytes)
    }
    fn set_len(&self, path: &Path, len: u64) -> io::Result<()> {
        RealDisk.set_len(path, len)
    }
    fn sync_data(&self, path: &Path) -> io::Result<()> {
        self.sync.check()?;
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

fn open(path: &Path, disk: &Flaky) -> Store {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(path, PASSWORD)
        .unwrap()
}

/// Shred `pooja` with `shred`, put back the keyring from before, and read her record again.
fn revived(name: &str, shred: impl FnOnce(&Path, &Flaky, &mut Store)) -> Result<(), VathiDbError> {
    let path = tmp(name);
    let disk = Flaky::default();
    let mut s = open(&path, &disk);
    let owner = s.owner_identity();
    let id = s
        .put_for("pooja", &owner, b"Pooja Gosika's address")
        .unwrap();
    let saved = std::fs::read(s.keyring_path()).unwrap();
    shred(&path, &disk, &mut s);
    std::fs::write(s.keyring_path(), &saved).unwrap();
    drop(s);
    open(&path, &disk).get_for("pooja", id).map(drop)
}

#[test]
fn bytes_that_look_like_a_mark_are_refused_from_every_writer() {
    let path = tmp("marks-refused");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let gosika = Identity::generate();
    s.trust(&gosika.public()).unwrap();
    let fake = [MARK, &u64::MAX.to_le_bytes(), &[0u8; 32]].concat();
    for who in [&owner, &gosika] {
        assert!(matches!(
            s.put(who, &fake),
            Err(VathiDbError::ReservedPrefix)
        ));
        let batched = s.batch(|b| b.put(who, &fake));
        assert!(matches!(batched, Err(VathiDbError::ReservedPrefix)));
    }
    let id = s.put_for("pooja", &owner, b"Pooja").unwrap();
    assert_eq!(&*s.get_for("pooja", id).unwrap(), b"Pooja");
}

#[test]
fn a_shred_whose_mark_failed_is_marked_by_the_retry() {
    let read = revived("marks-failed-shred", |_, disk, s| {
        disk.write.next(1);
        assert!(s.shred("pooja").is_err());
        // The mark is written before the keyring changes, so the failed shred left the key: the retry shreds it.
        assert!(s.shred("pooja").unwrap());
    });
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
}

#[test]
fn a_shred_whose_mark_failed_is_marked_by_the_next_put_for() {
    let read = revived("marks-failed-then-put-for", |_, disk, s| {
        disk.write.next(1);
        assert!(s.shred("pooja").is_err());
        let owner = s.owner_identity();
        s.put_for("gosika", &owner, b"Gosika").unwrap();
    });
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
}

#[test]
fn a_shred_by_a_store_that_is_behind_changes_nothing() {
    let path = tmp("marks-behind");
    let disk = Flaky::default();
    let mut a = open(&path, &disk);
    let owner = a.owner_identity();
    let id = a.put_for("pooja", &owner, b"Pooja Gosika").unwrap();
    let ring = std::fs::read(a.keyring_path()).unwrap();
    open(&path, &disk).put(&owner, b"other program").unwrap();
    assert!(matches!(a.shred("pooja"), Err(VathiDbError::Conflict)));
    assert_eq!(std::fs::read(a.keyring_path()).unwrap(), ring);
    drop(a);
    let mut a = open(&path, &disk);
    assert_eq!(&*a.get_for("pooja", id).unwrap(), b"Pooja Gosika");
    assert!(a.shred("pooja").unwrap());
    assert!(matches!(
        a.get_for("pooja", id),
        Err(VathiDbError::Shredded(_))
    ));
}

#[test]
fn a_new_subject_from_a_store_that_is_behind_changes_nothing() {
    let path = tmp("marks-behind-put-for");
    let disk = Flaky::default();
    let mut a = open(&path, &disk);
    let owner = a.owner_identity();
    a.put_for("gosika", &owner, b"Gosika").unwrap();
    let ring = std::fs::read(a.keyring_path()).unwrap();
    open(&path, &disk).put(&owner, b"other program").unwrap();
    assert!(matches!(
        a.put_for("pooja", &owner, b"Pooja"),
        Err(VathiDbError::Conflict)
    ));
    assert_eq!(std::fs::read(a.keyring_path()).unwrap(), ring);
}

#[test]
fn an_old_keyring_is_caught_after_a_shred_in_every_order() {
    let read = revived("marks-plain-shred", |_, _, s| {
        assert!(s.shred("pooja").unwrap())
    });
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
    let read = revived("marks-shred-by-other", |path, disk, _| {
        assert!(open(path, disk).shred("pooja").unwrap());
    });
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
}

#[test]
fn an_open_store_never_goes_back_to_an_older_keyring() {
    let path = tmp("marks-open-store");
    let disk = Flaky::default();
    let mut a = open(&path, &disk);
    let owner = a.owner_identity();
    let id = a.put_for("pooja", &owner, b"Pooja Gosika").unwrap();
    let saved = std::fs::read(a.keyring_path()).unwrap();
    assert!(open(&path, &disk).shred("pooja").unwrap());
    assert!(matches!(
        a.get_for("pooja", id),
        Err(VathiDbError::Shredded(_))
    ));
    std::fs::write(a.keyring_path(), &saved).unwrap();
    assert!(matches!(
        a.get_for("pooja", id),
        Err(VathiDbError::KeyringOutdated)
    ));
}

#[test]
fn a_lost_keyring_is_never_replaced_by_a_new_one() {
    let path = tmp("marks-lost");
    let disk = Flaky::default();
    let mut s = open(&path, &disk);
    let owner = s.owner_identity();
    s.put_for("pooja", &owner, b"Pooja").unwrap();
    std::fs::remove_file(s.keyring_path()).unwrap();
    assert!(matches!(
        s.has_subject("pooja"),
        Err(VathiDbError::KeyringMissing)
    ));
    let more = s.put_for("gosika", &owner, b"Gosika");
    assert!(
        matches!(more, Err(VathiDbError::KeyringMissing)),
        "{more:?}"
    );
    assert!(!s.keyring_path().exists());
}
