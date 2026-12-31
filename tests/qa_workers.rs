//! QA: edge cases and known bugs in the background workers; ignored tests fail on purpose.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, tmp, two_records};
use vathidb::VathiDbError;
use vathidb::signing::Identity;
use vathidb::workers::{
    self, BACKUP_EXT, Backup, Health, RestoreTester, Verifier, Worker, backups,
};

/// A fresh, empty folder for one test.
fn folder(name: &str) -> PathBuf {
    let dir = tmp(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn add_record(path: &Path, text: &[u8]) {
    let mut s = common::open(path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, text).unwrap();
}

fn file_name(p: &Path) -> String {
    p.file_name().unwrap().to_string_lossy().into_owned()
}

#[test]
fn the_verifier_catches_a_swapped_signer_key() {
    let path = two_records("qa-swap");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.trust(&Identity::generate().public()).unwrap();
    drop(s);
    let mut v = Verifier::new(&path);
    v.run().unwrap();
    // Someone without the password replaces the unused trusted key with their own.
    let intruder = hex::encode(Identity::generate().public().ed25519);
    edit_entries(&path, |e| {
        let last = e.iter().filter(|x| x["type"] == "signer").count() - 1;
        let i = nth_of(e, "signer", last);
        e[i]["public_key"] = intruder.into();
    });
    assert!(v.run().is_err(), "a different signer set must not pass");
}

#[test]
fn the_clerk_refuses_to_back_up_a_rolled_back_database() {
    let path = two_records("qa-bk-roll");
    let dir = folder("qa-bk-roll-dir");
    let old = fs::read(&path).unwrap();
    add_record(&path, b"third");
    let mut clerk = Backup::new(&path, &dir).keep(1);
    clerk.run().unwrap();
    fs::write(&path, &old).unwrap();
    let result = clerk.run();
    let newest = backups(&dir).unwrap().pop().unwrap();
    assert!(
        result.is_err(),
        "rolled back state was backed up: {result:?}"
    );
    assert_ne!(fs::read(newest).unwrap(), old);
}

#[test]
fn pruning_keeps_other_databases_backups() {
    let dir = folder("qa-bk-shared");
    let pooja = two_records("qa-bk-pooja");
    let gosika = two_records("qa-bk-gosika");
    Backup::new(&pooja, &dir).keep(1).run().unwrap();
    Backup::new(&gosika, &dir).keep(1).run().unwrap();
    // Sorted by name, so whichever database sorts first loses its only backup.
    let names: Vec<String> = backups(&dir)
        .unwrap()
        .iter()
        .map(|p| file_name(p))
        .collect();
    for db in [&pooja, &gosika] {
        let db = file_name(db);
        let found = names.iter().any(|n| n.starts_with(&db));
        assert!(found, "the only backup of {db} was deleted: {names:?}");
    }
}

#[test]
fn a_backup_never_overwrites_an_existing_backup() {
    let path = two_records("qa-bk-clash");
    let dir = folder("qa-bk-clash-dir");
    // Another clerk's backups up to now; names dated ahead of the clock are refused.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let name = file_name(&path);
    for ms in now - 2999..=now {
        fs::write(dir.join(format!("{name}.{ms:015}.{BACKUP_EXT}")), b"Pooja").unwrap();
    }
    Backup::new(&path, &dir).keep(10_000).run().unwrap();
    let all = backups(&dir).unwrap();
    let kept = all
        .iter()
        .filter(|p| fs::read(p).unwrap() == b"Pooja")
        .count();
    assert_eq!(kept, 3000, "an existing backup was replaced");
}

#[test]
fn the_tester_rejects_a_newest_backup_that_lost_records() {
    let path = two_records("qa-rt-trunc");
    let dir = folder("qa-rt-trunc-dir");
    let mut clerk = Backup::new(&path, &dir);
    clerk.run().unwrap();
    add_record(&path, b"third");
    std::thread::sleep(Duration::from_millis(2));
    clerk.run().unwrap();
    // Cut the newest backup short so its last commit is lost.
    let newest = backups(&dir).unwrap().pop().unwrap();
    let bytes = fs::read(&newest).unwrap();
    fs::write(&newest, &bytes[..bytes.len() - 5]).unwrap();
    let result = RestoreTester::new(&dir).run();
    assert!(result.is_err(), "a truncated backup passed: {result:?}");
}

#[test]
fn a_folder_named_like_a_backup_does_not_break_the_clerk() {
    let path = two_records("qa-bk-subdir");
    let dir = folder("qa-bk-subdir-dir");
    fs::create_dir(dir.join(format!("archive.{BACKUP_EXT}"))).unwrap();
    let result = Backup::new(&path, &dir).keep(1).run();
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn a_panicking_worker_reports_an_error() {
    struct Broken;
    impl Worker for Broken {
        fn name(&self) -> &'static str {
            "broken"
        }
        fn run(&mut self) -> Result<String, VathiDbError> {
            panic!("Pooja's worker broke")
        }
    }
    let handle = workers::spawn(Broken, Duration::from_millis(10));
    let report = handle.reports.recv_timeout(Duration::from_secs(10));
    assert!(
        matches!(report, Ok(r) if r.result.is_err()),
        "no error report"
    );
}

#[cfg(unix)]
#[test]
fn health_reports_a_folder_anyone_can_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = folder("qa-hl-open-dir");
    let path = dir.join("pooja.vathidb");
    fs::copy(two_records("qa-hl-open"), &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    let result = Health::new(&path).run();
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn odd_files_are_errors_not_panics() {
    let dir = folder("qa-odd");
    let empty = dir.join("empty");
    fs::write(&empty, b"").unwrap();
    let text = dir.join("notes.txt");
    fs::write(&text, b"Pooja Gosika's notes, not a database").unwrap();
    for p in [&empty, &text, &dir, &dir.join("missing")] {
        assert!(Verifier::new(p).run().is_err(), "{}", p.display());
        let out = dir.join("out");
        assert!(Backup::new(p, &out).run().is_err(), "{}", p.display());
        assert!(!out.exists(), "nothing is created for a bad database");
    }
    assert!(Health::new(dir.join("missing")).run().is_err());
}

#[test]
fn the_verifier_catches_a_different_database_with_the_same_length() {
    let path = two_records("qa-same-len");
    let other = two_records("qa-same-len-other");
    let mut v = Verifier::new(&path);
    v.run().unwrap();
    fs::copy(&other, &path).unwrap();
    assert!(v.run().unwrap_err().to_string().contains("history"));
}

#[test]
fn the_clerk_leaves_other_files_alone_and_keeps_at_least_one() {
    let path = two_records("qa-bk-others");
    let dir = folder("qa-bk-others-dir");
    fs::write(dir.join("pooja-notes.txt"), b"keep me").unwrap();
    fs::write(dir.join(format!("x.{BACKUP_EXT}.vathidb-tmp")), b"half").unwrap();
    let mut clerk = Backup::new(&path, &dir).keep(0);
    clerk.run().unwrap();
    add_record(&path, b"third");
    std::thread::sleep(Duration::from_millis(2));
    clerk.run().unwrap();
    assert_eq!(backups(&dir).unwrap().len(), 1);
    assert!(dir.join("pooja-notes.txt").exists());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
}

#[test]
fn the_tester_ignores_leftover_temp_files_and_needs_a_backup() {
    let dir = folder("qa-rt-temp");
    fs::write(dir.join(format!("x.{BACKUP_EXT}.vathidb-tmp")), b"half").unwrap();
    assert!(RestoreTester::new(&dir).run().is_err());
    assert!(RestoreTester::new(dir.join("missing")).run().is_err());
    Backup::new(two_records("qa-rt-temp-db"), &dir)
        .run()
        .unwrap();
    assert!(RestoreTester::new(&dir).run().is_ok());
}

#[test]
fn health_reports_a_missing_backup_folder_and_handles_a_folder_path() {
    let path = two_records("qa-hl-nodir");
    let result = Health::new(&path).backups(tmp("qa-hl-nodir-missing")).run();
    assert!(result.unwrap_err().to_string().contains("no backups yet"));
    let dir = folder("qa-hl-folder-as-db");
    let _ = Health::new(&dir).run();
}

#[test]
fn a_stopped_worker_stops_promptly_during_a_long_interval() {
    let path = two_records("qa-stop");
    let handle = workers::spawn(Verifier::new(&path), Duration::from_secs(3600));
    handle
        .reports
        .recv_timeout(Duration::from_secs(10))
        .unwrap();
    let start = std::time::Instant::now();
    handle.stop();
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_tester_rejects_a_newest_backup_with_a_different_history() {
    let path = two_records("qa-rt-other");
    let dir = folder("qa-rt-other-dir");
    Backup::new(&path, &dir).run().unwrap();
    // Another database with the same number of records, saved under this database's name.
    let other = two_records("qa-rt-other-db");
    std::thread::sleep(Duration::from_millis(2));
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let planted = dir.join(format!("{name}.{ms:015}.{BACKUP_EXT}"));
    fs::copy(&other, &planted).unwrap();
    let result = RestoreTester::new(&dir).run();
    assert!(
        matches!(result, Err(VathiDbError::HistoryMismatch(0))),
        "another database's backup passed: {result:?}"
    );
}

#[test]
fn a_failed_pruning_is_finished_on_the_next_pass() {
    let path = two_records("qa-bk-retry");
    let dir = folder("qa-bk-retry-dir");
    let name = file_name(&path);
    let mut clerk = Backup::new(&path, &dir).keep(1);
    clerk.run().unwrap();
    add_record(&path, b"third");
    // An older backup whose renewals are a folder with a file in it, so removing them fails.
    let old = dir.join(format!("{name}.{:015}.{BACKUP_EXT}", 1));
    fs::write(&old, b"old").unwrap();
    let blocker = dir.join(format!("{name}.{:015}.{BACKUP_EXT}.renewals", 1));
    fs::create_dir(&blocker).unwrap();
    fs::write(blocker.join("inside"), b"x").unwrap();
    assert!(clerk.run().is_err());
    fs::remove_dir_all(&blocker).unwrap();
    // The database did not change, yet the second pass finishes the pruning.
    clerk.run().unwrap();
    let mine = backups(&dir)
        .unwrap()
        .iter()
        .filter(|p| file_name(p).starts_with(&name))
        .count();
    assert_eq!(mine, 1);
}
