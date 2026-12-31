//! The backup clerk, verifier and restore tester refuse a copy that lost a level upgrade or is older.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{PASSWORD, tmp};
use vathidb::signing::Level;
use vathidb::workers::{Backup, RestoreTester, Verifier, Worker, backups};
use vathidb::{KdfParams, Store, VathiDbError};

fn open(path: &Path, password: &[u8]) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .open(path, password)
}

fn open_std(path: &Path) -> Store {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .level(Level::Standard)
        .open(path, PASSWORD)
        .unwrap()
}

fn add(path: &Path, password: &[u8], text: &[u8]) {
    let mut s = open(path, password).unwrap();
    let me = s.owner_identity();
    s.put(&me, text).unwrap();
}

fn opens_with(backup: &Path, password: &[u8]) -> bool {
    let copy = PathBuf::from(format!("{}.try", backup.display()));
    let _ = fs::remove_file(&copy);
    fs::copy(backup, &copy).unwrap();
    let ok = open(&copy, password).is_ok();
    let _ = fs::remove_file(&copy);
    ok
}

#[test]
fn the_clerk_refuses_an_older_copy_from_before_a_level_upgrade() {
    let path = tmp("lineage-level");
    let dir = tmp("lineage-level-backups");
    {
        let mut s = open_std(&path);
        let me = s.owner_identity();
        s.put(&me, b"Pooja").unwrap();
    }
    let before = fs::read(&path).unwrap();
    {
        let mut s = open_std(&path);
        let me = s.owner_identity();
        s.upgrade_signer(&me.at_level(Level::High)).unwrap();
    }
    let up = Backup::new(&path, &dir).keep(1).run();
    println!("after upgrade: {up:?}");
    fs::write(&path, &before).unwrap();
    let clerk = Backup::new(&path, &dir).keep(1).run();
    let verifier = {
        let mut v = Verifier::new(&path);
        fs::write(
            &path,
            fs::read(backups(&dir).unwrap().last().unwrap()).unwrap(),
        )
        .ok();
        let _ = v.run();
        fs::write(&path, &before).unwrap();
        v.run()
    };
    let left = backups(&dir).unwrap();
    let levels: Vec<_> = left
        .iter()
        .map(|b| vathidb::store::audit_file(b).unwrap().signers[0].level)
        .collect();
    println!("clerk: {clerk:?}; verifier: {verifier:?}; levels in backups left: {levels:?}");
    assert!(
        clerk.is_err(),
        "the clerk accepted the copy from before the upgrade"
    );
}

#[test]
fn the_verifier_notices_a_copy_from_before_a_level_upgrade() {
    let path = tmp("lineage-level-verifier");
    {
        let mut s = open_std(&path);
        let me = s.owner_identity();
        s.put(&me, b"Pooja").unwrap();
    }
    let before = fs::read(&path).unwrap();
    {
        let mut s = open_std(&path);
        let me = s.owner_identity();
        s.upgrade_signer(&me.at_level(Level::High)).unwrap();
    }
    let mut v = Verifier::new(&path);
    println!("after upgrade: {:?}", v.run());
    fs::write(&path, &before).unwrap();
    let r = v.run();
    println!("older copy put back: {r:?}");
    assert!(
        r.is_err(),
        "the verifier accepted the copy from before the upgrade"
    );
}

#[test]
fn the_clerk_refuses_an_older_copy_from_before_a_password_change() {
    let path = tmp("lineage-passwd");
    let dir = tmp("lineage-passwd-backups");
    add(&path, PASSWORD, b"Pooja");
    let before = fs::read(&path).unwrap();
    let new_pw: &[u8] = b"Gosika-new-strong-pass-77";
    open(&path, PASSWORD)
        .unwrap()
        .change_password(new_pw)
        .unwrap();
    println!("new password: {:?}", Backup::new(&path, &dir).keep(1).run());
    // The leaked old password works again in the copy put back.
    fs::write(&path, &before).unwrap();
    let rolled = Backup::new(&path, &dir).keep(1).run();
    println!("older copy: {rolled:?}");
    // One more write with the old password, as the attacker or an unaware user would.
    {
        let mut s = open(&path, PASSWORD).unwrap();
        let me = s.owner_identity();
        s.put(&me, b"gosika").unwrap();
    }
    let next = Backup::new(&path, &dir).keep(1).run();
    let left = backups(&dir).unwrap();
    let new_ok = left.iter().filter(|b| opens_with(b, new_pw)).count();
    println!(
        "next pass: {next:?}; {} backups left, {new_ok} open with the new password",
        left.len()
    );
    assert!(
        rolled.is_err() || new_ok > 0,
        "the clerk took the older copy and pruned the good backup"
    );
}

#[test]
fn a_renewal_after_the_last_write_is_backed_up() {
    let path = common::two_records("lineage-renew");
    let dir = tmp("lineage-renew-backups");
    Backup::new(&path, &dir).run().unwrap();
    open(&path, PASSWORD).unwrap().renew().unwrap();
    let r = Backup::new(&path, &dir).run();
    let saved = backups(&dir).unwrap().pop().unwrap();
    let side = PathBuf::from(format!("{}.renewals", saved.display()));
    let live = fs::read(format!("{}.renewals", path.display())).unwrap();
    println!("clerk: {r:?}; backup has renewals file: {}", side.exists());
    assert!(
        fs::read(&side).ok() == Some(live),
        "the renewal is not in any backup"
    );
}

#[test]
fn a_running_clerk_notices_an_older_copy_another_clerk_backed_past() {
    let path = common::two_records("lineage-two-clerks");
    let dir = tmp("lineage-two-clerks-backups");
    let mut daemon = Backup::new(&path, &dir);
    println!("daemon: {:?}", daemon.run());
    let old = fs::read(&path).unwrap();
    add(&path, PASSWORD, b"Pooja Gosika");
    // A one-off `vathidb backup` run saves the newer state.
    println!("cli: {:?}", Backup::new(&path, &dir).run());
    fs::write(&path, &old).unwrap();
    let r = daemon.run();
    let cli = Backup::new(&path, &dir).run();
    println!("older copy put back: daemon {r:?}; a new clerk {cli:?}");
    assert!(
        r.is_err(),
        "the running clerk calls the older copy unchanged"
    );
}

#[test]
fn a_backup_the_old_password_opens_is_named_in_every_report() {
    let path = tmp("lineage-forever");
    let dir = tmp("lineage-forever-backups");
    add(&path, PASSWORD, b"Pooja");
    Backup::new(&path, &dir).keep(1).run().unwrap();
    let new_pw: &[u8] = b"Gosika-new-strong-pass-77";
    open(&path, PASSWORD)
        .unwrap()
        .change_password(new_pw)
        .unwrap();
    for i in 0..5 {
        Backup::new(&path, &dir).keep(1).run().unwrap();
        add(&path, new_pw, format!("Pooja {i}").as_bytes());
    }
    let said = Backup::new(&path, &dir).keep(1).run().unwrap();
    let left = backups(&dir).unwrap();
    let old_pw: Vec<_> = left.iter().filter(|b| opens_with(b, PASSWORD)).collect();
    // Kept, as a password put back to an old one must not wear it away, and named for removal.
    assert_eq!(old_pw.len(), 1);
    assert!(said.contains(&old_pw[0].display().to_string()), "{said}");
    assert!(said.contains("remove it by hand"), "{said}");
}

#[test]
fn a_clerk_that_waited_for_the_folder_lock_does_not_call_a_newer_backup_a_rollback() {
    let path = common::two_records("lineage-wait");
    let dir = tmp("lineage-wait-backups");
    fs::create_dir_all(&dir).unwrap();
    Backup::new(&path, &dir).run().unwrap();
    let lock = fs::File::create(dir.join(".vathidb-clerk.lock")).unwrap();
    lock.lock().unwrap();
    let p = path.clone();
    let d = dir.clone();
    let waiting = std::thread::spawn(move || Backup::new(&p, &d).run());
    std::thread::sleep(std::time::Duration::from_millis(500));
    // Meanwhile a write lands and the clerk holding the folder saves it.
    add(&path, PASSWORD, b"Pooja Gosika");
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    fs::copy(&path, dir.join(format!("{name}.{now:015}.vathidb-backup"))).unwrap();
    drop(lock);
    let r = waiting.join().unwrap();
    eprintln!("clerk that waited: {r:?}");
    assert!(r.is_ok(), "false rollback alarm");
}

#[test]
fn the_restore_tester_refuses_a_newest_backup_from_before_a_level_upgrade() {
    let path = tmp("lineage-restore-level");
    let dir = tmp("lineage-restore-level-backups");
    {
        let mut s = open_std(&path);
        let me = s.owner_identity();
        s.put(&me, b"Pooja").unwrap();
    }
    let before = fs::read(&path).unwrap();
    {
        let mut s = open_std(&path);
        let me = s.owner_identity();
        s.upgrade_signer(&me.at_level(Level::High)).unwrap();
    }
    Backup::new(&path, &dir).run().unwrap();
    let mut tester = RestoreTester::new(&dir);
    println!("first: {:?}", tester.run());
    // An older copy lands in the folder as the newest backup.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    fs::write(
        dir.join(format!("{name}.{now:015}.vathidb-backup")),
        &before,
    )
    .unwrap();
    let r = tester.run();
    println!("older copy newest: {r:?}");
    assert!(
        r.is_err(),
        "the restore tester passes a newest backup older than the one before"
    );
}

#[cfg(unix)]
#[test]
fn a_pipe_at_the_database_path_does_not_hang_the_workers_and_their_stop() {
    let path = tmp("lineage-pipe");
    let ok = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let (tx, rx) = std::sync::mpsc::channel();
    let p = path.clone();
    std::thread::spawn(move || {
        let h = vathidb::workers::spawn(Verifier::new(&p), std::time::Duration::from_secs(1));
        h.stop();
        let _ = tx.send(());
    });
    let stopped = rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok();
    let (tx, rx) = std::sync::mpsc::channel();
    let p = path.clone();
    std::thread::spawn(move || {
        let _ = tx.send(Backup::new(&p, tmp("lineage-pipe-backups")).run().map(drop));
    });
    let clerk = rx.recv_timeout(std::time::Duration::from_secs(5));
    eprintln!("verifier stop returned within 5 s: {stopped}; clerk answer within 5 s: {clerk:?}");
    assert!(stopped && clerk.is_ok(), "a worker hangs on a pipe");
}
