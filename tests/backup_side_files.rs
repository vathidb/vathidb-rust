//! Backups: two clerks at once, names the user chose, renewals beside each copy, a backup's
//! time; and side files: an access log given the wrong file, a missing subject keyring.

mod common;

use std::fs;
use std::path::PathBuf;

use common::{PASSWORD, open, tmp, two_records};
use vathidb::VathiDbError;
use vathidb::workers::{Backup, Worker, backups};

fn add(path: &std::path::Path, text: &[u8]) {
    let mut s = open(path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, text).unwrap();
}

#[test]
fn two_clerks_at_once_always_leave_a_backup() {
    let path = two_records("clerks-at-once");
    let dir = tmp("clerks-at-once-backups");
    for round in 0..5 {
        add(&path, format!("Pooja {round}").as_bytes());
        std::thread::scope(|t| {
            let runs: Vec<_> = (0..2)
                .map(|_| t.spawn(|| Backup::new(&path, &dir).keep(1).run()))
                .collect();
            for r in runs {
                r.join().unwrap().unwrap();
            }
        });
        assert!(!backups(&dir).unwrap().is_empty(), "round {round}");
    }
}

#[test]
fn copies_the_user_named_are_never_pruned() {
    let path = two_records("clerk-names");
    let dir = tmp("clerk-names-backups");
    fs::create_dir_all(&dir).unwrap();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let mine = dir.join(format!("{name}.before-upgrade.vathidb-backup"));
    fs::copy(&path, &mine).unwrap();
    for i in 0..3 {
        add(&path, format!("Pooja Gosika {i}").as_bytes());
        Backup::new(&path, &dir).keep(1).run().unwrap();
    }
    assert!(mine.exists());
    assert_eq!(backups(&dir).unwrap().len(), 1);
}

#[test]
fn a_backup_keeps_the_renewals_and_the_databases_time() {
    let path = two_records("clerk-renewals");
    let dir = tmp("clerk-renewals-backups");
    open(&path, PASSWORD).unwrap().renew().unwrap();
    let db_time = fs::metadata(&path).unwrap().modified().unwrap();
    Backup::new(&path, &dir).run().unwrap();
    let saved = backups(&dir).unwrap().pop().unwrap();
    assert_eq!(fs::metadata(&saved).unwrap().modified().unwrap(), db_time);
    let mut renewals = saved.into_os_string();
    renewals.push(".renewals");
    let mut original = path.into_os_string();
    original.push(".renewals");
    assert_eq!(
        fs::read(PathBuf::from(renewals)).unwrap(),
        fs::read(original).unwrap()
    );
}

#[test]
fn a_file_that_is_not_an_access_log_is_refused_and_kept() {
    let path = two_records("log-wrong-file");
    let note = tmp("log-wrong-file-note");
    fs::write(&note, b"{ Pooja Gosika's note").unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    assert!(matches!(
        s.audited(&note).err(),
        Some(VathiDbError::AccessLogTampered(_))
    ));
    assert_eq!(fs::read(&note).unwrap(), b"{ Pooja Gosika's note");
}

#[test]
fn a_missing_keyring_is_not_reported_as_shredded() {
    let path = tmp("keyring-missing");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    let id = s.put_for("pooja", &me, b"Pooja Gosika").unwrap();
    fs::remove_file(s.keyring_path()).unwrap();
    assert!(matches!(
        s.get_for("pooja", id),
        Err(VathiDbError::KeyringMissing)
    ));
    // No new keyring is started in its place, so the real one can still be restored.
    let more = s.put_for("pooja-r2", &me, b"Pooja R2");
    assert!(
        matches!(more, Err(VathiDbError::KeyringMissing)),
        "{more:?}"
    );
    assert!(matches!(
        s.shred("pooja"),
        Err(VathiDbError::KeyringMissing)
    ));
    assert!(!s.keyring_path().exists());
}
