//! Putting a backup back on purpose, writing to a copy, and garbled key slots seen by the
//! backup clerk.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, tmp, two_records};
use vathidb::workers::{Backup, Worker, backups};
use vathidb::{FileAnchor, KdfParams, Store, VathiDbError};

fn open_at(path: &Path, anchors: &Path, accept: bool) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(FileAnchor::new(anchors))
        .accept_older_copy(accept)
        .open(path, PASSWORD)
}

fn put(path: &Path, anchors: &Path, text: &[u8]) {
    let mut s = open_at(path, anchors, false).unwrap();
    let me = s.owner_identity();
    s.put(&me, text).unwrap();
}

#[test]
fn a_backup_missing_the_last_write_is_accepted_on_purpose_only() {
    let (path, anchors) = (tmp("restore-db"), tmp("restore-anchors"));
    put(&path, &anchors, b"Pooja");
    let backup = tmp("restore-backup");
    fs::copy(&path, &backup).unwrap();
    put(&path, &anchors, b"Pooja Gosika");
    fs::copy(&backup, &path).unwrap();
    let refused = open_at(&path, &anchors, false).err().unwrap().to_string();
    assert!(
        refused.contains("rollback detected") && refused.contains("accept-restore"),
        "{refused}"
    );
    assert_eq!(open_at(&path, &anchors, true).unwrap().len(), 1);
    // Accepted once, it opens as usual and new writes go on from it.
    put(&path, &anchors, b"after the restore");
    assert_eq!(open_at(&path, &anchors, false).unwrap().len(), 2);
}

#[test]
fn accepting_still_refuses_a_file_that_fails_its_checks() {
    let (path, anchors) = (tmp("restore-bad"), tmp("restore-bad-anchors"));
    put(&path, &anchors, b"Pooja");
    let mut bytes = fs::read(&path).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(open_at(&path, &anchors, true).is_err());
}

#[test]
fn a_live_database_locked_by_a_written_copy_can_be_accepted_again() {
    let (path, anchors) = (tmp("copy-live"), tmp("copy-anchors"));
    put(&path, &anchors, b"Pooja");
    let copy = tmp("copy-of-live");
    fs::copy(&path, &copy).unwrap();
    put(&copy, &anchors, b"a test write in the copy");
    let refused = open_at(&path, &anchors, false).err().unwrap().to_string();
    assert!(
        refused.contains("a copy of this database was written to"),
        "{refused}"
    );
    assert_eq!(open_at(&path, &anchors, true).unwrap().len(), 1);
}

fn backed_up(name: &str) -> (PathBuf, PathBuf) {
    let path = two_records(name);
    (path.clone(), tmp(&format!("{name}-backups")))
}

#[test]
fn garbled_key_slots_never_wear_away_the_good_backups() {
    let (path, dir) = backed_up("garbled-slots");
    let mut clerk = Backup::new(&path, &dir).keep(3);
    clerk.run().unwrap();
    for _ in 0..6 {
        edit_entries(&path, |e| {
            let i = nth_of(e, "key_slot", 0);
            let salt = e[i]["salt"]
                .as_str()
                .unwrap()
                .chars()
                .rev()
                .collect::<String>();
            e[i]["salt"] = salt.into();
        });
        let report = clerk.run().unwrap();
        assert!(report.contains("key slots changed"), "{report}");
        std::thread::sleep(Duration::from_millis(3));
        clerk.run().unwrap();
    }
    let opens = backups(&dir)
        .unwrap()
        .iter()
        .filter(|p| common::open(p, PASSWORD).is_ok())
        .count();
    assert!(opens > 0, "no backup left opens with the password");
}
