//! Failed syncs, failed rewrites, crash damage and a deleted lock file never cost saved data.

mod common;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{PASSWORD, open, tmp};
use vathidb::store::{RealDisk, Storage, repair};
use vathidb::{KdfParams, Store};

/// The real disk, with one failing sync and a count of whole-file rewrites.
#[derive(Clone, Default)]
struct Flaky(Arc<(AtomicU32, AtomicU32)>);

impl Storage for Flaky {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(p)
    }
    fn size(&self, p: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(p)
    }
    fn write_at(&self, p: &Path, o: u64, b: &[u8]) -> io::Result<()> {
        RealDisk.write_at(p, o, b)
    }
    fn set_len(&self, p: &Path, l: u64) -> io::Result<()> {
        RealDisk.set_len(p, l)
    }
    fn sync_data(&self, p: &Path) -> io::Result<()> {
        match self.0.0.fetch_sub(1, Ordering::SeqCst) {
            1 => Err(io::Error::other("the disk failed the sync")),
            _ => RealDisk.sync_data(p),
        }
    }
    fn create(&self, p: &Path, b: &[u8]) -> io::Result<()> {
        self.0.1.fetch_add(1, Ordering::SeqCst);
        RealDisk.create(p, b)
    }
    fn sync_parent(&self, p: &Path) -> io::Result<()> {
        RealDisk.sync_parent(p)
    }
}

#[test]
fn a_failed_sync_rewrites_the_whole_file_at_once() {
    let path = tmp("failed-sync");
    let disk = Flaky::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(&path, PASSWORD)
        .unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    let rewrites = disk.0.1.load(Ordering::SeqCst);
    disk.0.0.store(1, Ordering::SeqCst);
    // The append's sync fails, so the write is made again as a whole new file, synced.
    s.put(&me, b"Pooja Gosika").unwrap();
    assert_eq!(
        disk.0.1.load(Ordering::SeqCst),
        rewrites + 1,
        "it only appended"
    );
    s.put(&me, b"appends again").unwrap();
    assert_eq!(disk.0.1.load(Ordering::SeqCst), rewrites + 1);
    drop(s);
    assert_eq!(open(&path, PASSWORD).unwrap().len(), 3);
}

#[test]
fn a_failed_rewrite_leaves_no_temp_file() {
    let dir = tmp("failed-rewrite");
    fs::create_dir_all(dir.join("db/inside")).unwrap();
    // A folder in the database's place makes the final rename fail.
    assert!(RealDisk.create(&dir.join("db"), b"Pooja").is_err());
    assert!(!dir.join("db.vathidb-tmp").exists());
}

#[test]
fn repair_cuts_damage_back_to_the_last_good_commit() {
    let path = tmp("repair");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    let good = fs::metadata(&path).unwrap().len() as usize;
    s.put(
        &me,
        b"Pooja Gosika, a page that reached the disk out of order",
    )
    .unwrap();
    drop(s);
    let mut bytes = fs::read(&path).unwrap();
    bytes[good + 20] ^= 0xff;
    fs::write(&path, &bytes).unwrap();
    assert!(open(&path, PASSWORD).is_err());
    let r = repair(&path).unwrap().expect("damage found");
    assert_eq!(
        (r.kept as usize, r.kept + r.dropped),
        (good, bytes.len() as u64)
    );
    assert_eq!(fs::read(&r.saved_as).unwrap(), bytes);
    assert_eq!(open(&path, PASSWORD).unwrap().len(), 1);
    assert!(repair(&path).unwrap().is_none());
}

/// The real disk, pausing a write just before it changes the file.
struct Paused(Mutex<Sender<()>>, Mutex<Receiver<()>>);

impl Storage for Paused {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(p)
    }
    fn size(&self, p: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(p)
    }
    fn write_at(&self, p: &Path, o: u64, b: &[u8]) -> io::Result<()> {
        RealDisk.write_at(p, o, b)
    }
    fn set_len(&self, p: &Path, l: u64) -> io::Result<()> {
        self.0.lock().unwrap().send(()).unwrap();
        let _ = self.1.lock().unwrap().recv_timeout(Duration::from_secs(3));
        RealDisk.set_len(p, l)
    }
    fn sync_data(&self, p: &Path) -> io::Result<()> {
        RealDisk.sync_data(p)
    }
    fn create(&self, p: &Path, b: &[u8]) -> io::Result<()> {
        RealDisk.create(p, b)
    }
    fn sync_parent(&self, p: &Path) -> io::Result<()> {
        RealDisk.sync_parent(p)
    }
}

#[test]
fn deleting_the_lock_file_mid_write_never_loses_a_saved_record() {
    let path = tmp("lock-deleted");
    let mut first = open(&path, PASSWORD).unwrap();
    let me = first.owner_identity();
    first.put(&me, b"start").unwrap();
    let mut second = open(&path, PASSWORD).unwrap();
    let (reached, wait) = channel();
    let (go, paused) = channel();
    let (a, b) = std::thread::scope(|t| {
        let (me, path) = (&me, &path);
        let writer = t.spawn(move || {
            let disk = Paused(Mutex::new(reached), Mutex::new(paused));
            let mut s = Store::options().storage(disk).open(path, PASSWORD).unwrap();
            s.put(me, b"from Pooja").is_ok()
        });
        wait.recv().unwrap();
        let mut lock = path.as_os_str().to_owned();
        lock.push(".lock");
        fs::remove_file(lock).unwrap();
        let b = second.put(me, b"from Pooja Gosika").is_ok();
        let _ = go.send(());
        (writer.join().unwrap(), b)
    });
    assert_eq!(
        open(&path, PASSWORD).unwrap().len(),
        1 + a as usize + b as usize
    );
}
