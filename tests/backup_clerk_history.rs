//! The backup clerk compares with the newest intact backup, remembers it across runs, refuses
//! a copy from before a key rotation and clears its own stale temp files.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use common::{PASSWORD, open, tmp, two_records};
use vathidb::workers::{Backup, Worker, backups};

const NEW_PASSWORD: &[u8] = b"Gosika's second long passphrase";

fn add(path: &Path, text: &[u8]) {
    let mut s = open(path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, text).unwrap();
}

fn setup(name: &str) -> (PathBuf, PathBuf) {
    (two_records(name), tmp(&format!("{name}-backups")))
}

fn pause() {
    std::thread::sleep(Duration::from_millis(3));
}

#[test]
fn a_damaged_newest_backup_never_hides_an_older_copy() {
    let (path, dir) = setup("clerk-damaged");
    let old = fs::read(&path).unwrap();
    add(&path, b"third");
    let mut clerk = Backup::new(&path, &dir).keep(2);
    clerk.run().unwrap();
    pause();
    add(&path, b"fourth");
    clerk.run().unwrap();
    let newest = backups(&dir).unwrap().pop().unwrap();
    let mut bytes = fs::read(&newest).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    fs::write(&newest, bytes).unwrap();
    fs::write(&path, &old).unwrap();
    assert!(clerk.run().is_err(), "an older copy was backed up");
}

#[test]
fn a_new_clerk_sees_that_nothing_changed() {
    let (path, dir) = setup("clerk-unchanged");
    Backup::new(&path, &dir).keep(2).run().unwrap();
    pause();
    add(&path, b"Pooja");
    Backup::new(&path, &dir).keep(2).run().unwrap();
    pause();
    let report = Backup::new(&path, &dir).keep(2).run().unwrap();
    assert!(report.starts_with("unchanged"), "{report}");
    assert_eq!(backups(&dir).unwrap().len(), 2);
}

#[test]
fn a_copy_from_before_a_key_rotation_is_refused() {
    let (path, dir) = setup("clerk-rotation");
    let old = fs::read(&path).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    s.rotate_keys(NEW_PASSWORD).unwrap();
    drop(s);
    Backup::new(&path, &dir).keep(1).run().unwrap();
    fs::write(&path, old).unwrap();
    let refused = Backup::new(&path, &dir)
        .keep(1)
        .run()
        .err()
        .unwrap()
        .to_string();
    assert!(refused.contains("older copy"), "{refused}");
    assert!(open(backups(&dir).unwrap().last().unwrap(), NEW_PASSWORD).is_ok());
}

#[test]
fn stale_temp_files_of_failed_backups_are_removed() {
    let (path, dir) = setup("clerk-temp");
    fs::create_dir_all(&dir).unwrap();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let stale = dir.join(format!("{name}.000000000000001.vathidb-backup.vathidb-tmp"));
    let fresh = dir.join(format!("{name}.000000000000002.vathidb-backup.vathidb-tmp"));
    let other = dir.join("gosika.db.000000000000001.vathidb-backup.vathidb-tmp");
    for p in [&stale, &fresh, &other] {
        fs::write(p, b"partial").unwrap();
    }
    let hour_ago = SystemTime::now() - Duration::from_secs(7200);
    for p in [&stale, &other] {
        fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(hour_ago)
            .unwrap();
    }
    Backup::new(&path, &dir).run().unwrap();
    assert!(!stale.exists() && fresh.exists() && other.exists());
}
