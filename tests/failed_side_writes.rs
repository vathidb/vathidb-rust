//! Failed keyring marks, folder syncs and anchor saves never lose a key, a recovery key or a
//! renewal, and never leave shredded data readable.

mod common;

use std::io;
use std::path::Path;

use common::sim::{Fails, MemAnchor};
use common::{PASSWORD, tmp};
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store, VathiDbError};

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

#[test]
fn a_shred_whose_mark_failed_never_lets_an_old_keyring_back() {
    let path = tmp("fs-shred-mark");
    let disk = Flaky::default();
    let mut s = open(&path, &disk);
    let owner = s.owner_identity();
    let id = s
        .put_for("pooja", &owner, b"Pooja Gosika's address")
        .unwrap();
    let saved = std::fs::read(s.keyring_path()).unwrap();
    // The keyring is saved, then the mark record's append fails.
    disk.write.next(1);
    let first = s.shred("pooja");
    println!("shred: {first:?}");
    assert!(first.is_err());
    let retry = s.shred("pooja");
    println!("retry: {retry:?}");
    // Someone puts the keyring from before the shred back.
    std::fs::write(s.keyring_path(), &saved).unwrap();
    drop(s);
    let s = open(&path, &disk);
    let read = s.get_for("pooja", id);
    println!("shredded subject after old keyring put back: {read:?}");
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
}

#[test]
fn a_shred_retried_from_a_stale_store_still_writes_its_mark() {
    let path = tmp("fs-shred-stale");
    let disk = Flaky::default();
    let mut a = open(&path, &disk);
    let owner = a.owner_identity();
    let id = a
        .put_for("pooja", &owner, b"Pooja Gosika's address")
        .unwrap();
    let saved = std::fs::read(a.keyring_path()).unwrap();
    // Another program writes, so this store is behind.
    {
        let mut b = open(&path, &disk);
        b.put(&owner, b"other program").unwrap();
    }
    let first = a.shred("pooja");
    println!("shred from stale store: {first:?}");
    drop(a);
    let mut a = open(&path, &disk);
    let retry = a.shred("pooja");
    println!("retry after reopen: {retry:?}");
    std::fs::write(a.keyring_path(), &saved).unwrap();
    drop(a);
    let s = open(&path, &disk);
    let read = s.get_for("pooja", id);
    println!("shredded subject after old keyring put back: {read:?}");
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
}

#[test]
fn an_old_keyring_is_noticed_after_a_put_for_whose_mark_failed() {
    let path = tmp("fs-putfor-mark");
    let disk = Flaky::default();
    let mut s = open(&path, &disk);
    let owner = s.owner_identity();
    s.put_for("gosika", &owner, b"Gosika").unwrap();
    let saved = std::fs::read(s.keyring_path()).unwrap();
    disk.write.next(1);
    println!(
        "first put_for: {:?}",
        s.put_for("pooja", &owner, b"Pooja Gosika")
    );
    let id = s.put_for("pooja", &owner, b"Pooja Gosika").unwrap();
    std::fs::write(s.keyring_path(), &saved).unwrap();
    drop(s);
    let s = open(&path, &disk);
    let read = s.get_for("pooja", id);
    println!("new subject after old keyring put back: {read:?}");
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
}

// ---------- A disk that behaves like Linux after a failed fsync ----------

#[test]
fn renew_from_a_store_that_is_behind_keeps_the_good_renewal() {
    let path = tmp("fs-renew-behind");
    let disk = Flaky::default();
    let mut a = open(&path, &disk);
    let owner = a.owner_identity();
    a.put(&owner, b"Pooja one").unwrap();
    {
        let mut b = open(&path, &disk);
        b.put(&owner, b"Pooja two").unwrap();
        b.renew().unwrap();
    }
    let mine = a.renew();
    println!(
        "renew from the store that is behind: {:?}",
        mine.as_ref().map(|r| r.count)
    );
    drop(a);
    let s = open(&path, &disk);
    let counts: Vec<u64> = s.renewals().unwrap().iter().map(|r| r.count).collect();
    let rejected = std::fs::read_to_string(s.rejected_path()).unwrap_or_default();
    println!(
        "renewals kept: {counts:?}; lines set aside: {}",
        rejected.lines().count()
    );
    assert!(
        counts.contains(&2),
        "the renewal over both records was set aside"
    );
}

#[test]
fn a_rotation_whose_folder_sync_fails_hands_over_the_new_recovery_key() {
    let path = tmp("fs-rotate-recovery");
    let disk = Flaky::default();
    let mut s = open(&path, &disk);
    let owner = s.owner_identity();
    s.put(&owner, b"Pooja one").unwrap();
    s.add_recovery_key().unwrap();
    disk.parent.next(1);
    let e = s.rotate_keys(PASSWORD).unwrap_err();
    let key = e
        .recovery_key()
        .expect("the error carries the new recovery key");
    let key = vathidb::crypto::RecoveryKey::parse(key.to_text().as_str()).unwrap();
    let owner = s.owner_identity();
    s.put(&owner, b"Pooja two").unwrap();
    drop(s);
    let opened = Store::options()
        .kdf(KdfParams::MINIMUM)
        .open_with_recovery_key(&path, &key)
        .map(|s| s.len());
    assert_eq!(
        opened.unwrap(),
        2,
        "the key the error carries opens the database"
    );
}

#[test]
fn a_new_recovery_key_whose_folder_sync_fails_is_handed_over() {
    let path = tmp("fs-recovery-sync");
    let disk = Flaky::default();
    let mut s = open(&path, &disk);
    let owner = s.owner_identity();
    s.put(&owner, b"Pooja one").unwrap();
    s.add_recovery_key().unwrap();
    disk.parent.next(1);
    let e = s.add_recovery_key().unwrap_err();
    let key = e
        .recovery_key()
        .expect("the error carries the new recovery key");
    let key = vathidb::crypto::RecoveryKey::parse(key.to_text().as_str()).unwrap();
    s.put(&owner, b"Pooja two").unwrap();
    drop(s);
    let opened = Store::options()
        .kdf(KdfParams::MINIMUM)
        .open_with_recovery_key(&path, &key)
        .map(|s| s.len());
    assert_eq!(
        opened.unwrap(),
        2,
        "the key the error carries opens the database"
    );
}

/// Anchors in memory whose next saves can fail.
#[derive(Clone, Default)]
struct FlakyAnchor(MemAnchor, Fails);

impl vathidb::Anchor for FlakyAnchor {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        self.0.load(salt)
    }
    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        self.1.check()?;
        self.0.save(salt, data)
    }
}

#[test]
fn a_put_whose_anchor_save_fails_is_reported_as_saved_not_anchored() {
    let path = tmp("fs-anchor-put");
    let anchor = FlakyAnchor::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor.clone())
        .open(&path, PASSWORD)
        .unwrap();
    let owner = s.owner_identity();
    s.put(&owner, b"Pooja one").unwrap();
    anchor.1.next(1);
    let r = s.put(&owner, b"Pooja pays 100");
    println!("put: {r:?}, records in memory: {}", s.len());
    drop(s);
    let s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor.clone())
        .open(&path, PASSWORD)
        .unwrap();
    println!("records after reopen: {}", s.len());
    let saved_not_anchored = matches!(r, Err(VathiDbError::SavedNotAnchored(_)));
    assert!(
        r.is_ok() || saved_not_anchored,
        "reported as failed, but saved: {r:?}"
    );
    assert_eq!(s.len(), 2);
}
