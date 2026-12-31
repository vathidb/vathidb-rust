//! Backups carry the subject keyring, `check-log` names a missing folder, `publish` refuses an
//! empty folder name, and health stays quiet after a rewrite with the same bytes.

mod common;

use std::fs;
use std::path::Path;

use common::{PASSWORD, open, tmp, two_records};
use vathidb::witness::public_log;
use vathidb::workers::{Backup, Health, Worker, backups};

#[test]
fn a_restored_backup_reads_records_written_for_a_subject() {
    let path = tmp("restore-subjects");
    let dir = tmp("restore-subjects-backups");
    let id = {
        let mut s = open(&path, PASSWORD).unwrap();
        let me = s.owner_identity();
        s.put_for("Pooja Gosika", &me, b"for Pooja").unwrap()
    };
    Backup::new(&path, &dir).run().unwrap();
    let saved = backups(&dir).unwrap().pop().unwrap();
    let restored = tmp("restore-subjects-restored");
    fs::copy(&saved, &restored).unwrap();
    let mut keyring = saved.as_os_str().to_owned();
    keyring.push(".subjects");
    let mut target = restored.as_os_str().to_owned();
    target.push(".subjects");
    fs::copy(&keyring, &target).unwrap();
    let s = open(&restored, PASSWORD).unwrap();
    assert_eq!(*s.get_for("Pooja Gosika", id).unwrap(), b"for Pooja");
}

#[test]
fn checking_a_log_folder_that_does_not_exist_says_so() {
    let path = two_records("check-log-missing");
    let s = open(&path, PASSWORD).unwrap();
    let missing = tmp("check-log-missing-dir");
    let err = public_log::check(&missing, &[&s.checkpoint_vkey()]).unwrap_err();
    assert!(err.to_string().contains("no public log folder"), "{err}");
}

#[test]
fn publishing_to_an_empty_folder_name_is_refused() {
    let path = two_records("publish-empty-name");
    let s = open(&path, PASSWORD).unwrap();
    assert!(s.publish(Path::new("")).is_err());
    assert!(!Path::new("0.checkpoint").exists());
}

#[test]
fn health_is_quiet_after_the_database_is_put_back_from_its_backup() {
    let path = two_records("health-same-bytes");
    let dir = tmp("health-same-bytes-backups");
    Backup::new(&path, &dir).run().unwrap();
    let saved = backups(&dir).unwrap().pop().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&path, fs::read(&saved).unwrap()).unwrap();
    let found = Health::new(&path).backups(&dir).run();
    assert!(found.is_ok(), "{found:?}");
}
