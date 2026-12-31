//! A write after a cut-off tail, checkpoints from several programs, and what the backup clerk,
//! the restore tester and health see in odd folders.

mod common;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{PASSWORD, tmp, two_records};
use vathidb::store::{RealDisk, Storage};
use vathidb::workers::{Backup, Health, RestoreTester, Worker};
use vathidb::{KdfParams, Store};

/// The real disk, but appends fail while `failing` is set.
#[derive(Clone, Default)]
struct FullDisk {
    failing: Arc<AtomicBool>,
}

impl Storage for FullDisk {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(path)
    }
    fn size(&self, path: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(path)
    }
    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
        match self.failing.load(Ordering::SeqCst) {
            true => Err(io::Error::other("no space left")),
            false => RealDisk.write_at(path, offset, bytes),
        }
    }
    fn set_len(&self, path: &Path, len: u64) -> io::Result<()> {
        RealDisk.set_len(path, len)
    }
    fn sync_data(&self, path: &Path) -> io::Result<()> {
        RealDisk.sync_data(path)
    }
    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        RealDisk.create(path, bytes)
    }
    fn sync_parent(&self, path: &Path) -> io::Result<()> {
        RealDisk.sync_parent(path)
    }
}

#[test]
fn a_failed_write_after_a_torn_tail_does_not_block_the_next_one() {
    let path = two_records("pooja-torn-retry");
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"torn")
        .unwrap();
    let disk = FullDisk::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(&path, PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    disk.failing.store(true, Ordering::SeqCst);
    assert!(s.put(&pooja, b"third").is_err());
    disk.failing.store(false, Ordering::SeqCst);
    s.put(&pooja, b"third again").unwrap();
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(2).unwrap(), b"third again");
}

#[test]
fn programs_writing_checkpoints_at_once_all_succeed() {
    let path = two_records("pooja-checkpoints");
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut s = common::open(&path, PASSWORD).unwrap();
                (0..20).all(|_| s.checkpoint().is_ok())
            })
        })
        .collect();
    assert!(workers.into_iter().all(|w| w.join().unwrap()));
}

/// The backups of `db` in `dir`, oldest first.
fn copies(dir: &Path) -> Vec<PathBuf> {
    let mut all: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    all.retain(|p| p.extension().is_some_and(|x| x == "vathidb-backup"));
    all.sort();
    all
}

#[test]
fn an_emptied_backup_is_saved_again() {
    let path = two_records("pooja-emptied-backup");
    let dir = tmp("pooja-emptied-backup-dir");
    let mut clerk = Backup::new(&path, &dir);
    clerk.run().unwrap();
    fs::write(&copies(&dir)[0], b"").unwrap();
    let said = clerk.run().unwrap();
    assert!(said.starts_with("saved"), "{said}");
}

#[cfg(unix)]
#[test]
fn a_pipe_named_like_a_backup_is_left_alone() {
    let path = two_records("pooja-pipe-backup");
    let dir = tmp("pooja-pipe-backup-dir");
    fs::create_dir_all(&dir).unwrap();
    let name = path.file_name().unwrap().to_string_lossy();
    let pipe = dir.join(format!("{name}.000000000000001.vathidb-backup"));
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success());
    Backup::new(&path, &dir).run().unwrap();
    RestoreTester::new(&dir).run().unwrap();
}

#[test]
fn the_restore_tester_tests_every_database_in_the_folder() {
    let dir = tmp("pooja-two-dbs-dir");
    let (a, z) = (two_records("pooja-a"), two_records("pooja-z"));
    Backup::new(&a, &dir).run().unwrap();
    let damaged = copies(&dir)[0].clone();
    Backup::new(&z, &dir).run().unwrap();
    let mut bytes = fs::read(&damaged).unwrap();
    let last = bytes.len() - 40;
    bytes[last] ^= 1;
    fs::write(&damaged, bytes).unwrap();
    assert!(RestoreTester::new(&dir).run().is_err());
}

#[test]
fn health_ignores_the_temp_file_of_a_write_in_progress() {
    let path = two_records("pooja-health-busy");
    let mut temp = path.as_os_str().to_owned();
    temp.push(".vathidb-tmp");
    fs::write(temp, b"half").unwrap();
    let finding = Health::new(&path).run().unwrap_err().to_string();
    assert!(finding.contains("leftover temp file"), "{finding}");
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_name);
    let lock = lock.unwrap();
    lock.lock().unwrap();
    let said = Health::new(&path).run();
    assert!(said.is_ok(), "{said:?}");
}

#[cfg(unix)]
#[test]
fn health_checks_the_folder_behind_a_link() {
    use std::os::unix::fs::PermissionsExt;
    let open = tmp("pooja-open-folder");
    fs::create_dir_all(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let real = open.join("db.json");
    fs::rename(two_records("pooja-linked"), &real).unwrap();
    let link = tmp("pooja-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let finding = Health::new(&link).run().unwrap_err().to_string();
    assert!(finding.contains("written by anyone"), "{finding}");
}

#[test]
fn an_open_that_must_find_the_database_never_creates_one() {
    let path = common::tmp("pooja-existing-only");
    let err = vathidb::Store::options()
        .kdf(vathidb::KdfParams::MINIMUM)
        .existing_only(true)
        .open(&path, common::PASSWORD)
        .err()
        .unwrap();
    assert!(err.to_string().contains("no database at"), "{err}");
    assert!(!path.exists());
}
