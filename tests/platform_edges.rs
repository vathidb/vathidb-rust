//! Platform edges: links, pipes, odd names, file modes and owners.

mod common;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use common::{PASSWORD, open, tmp};
use vathidb::workers::{Backup, Verifier, Worker};

fn dir(name: &str) -> PathBuf {
    let d = tmp(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn db_with_two(path: &Path) {
    let mut s = open(path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    s.put(&pooja, b"Pooja Gosika").unwrap();
}

fn mkfifo(p: &Path) {
    assert!(
        std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .unwrap()
            .success()
    );
}

/// Runs `w` once on another thread; None if it has not finished within `secs`.
fn run_within(mut w: impl Worker, secs: u64) -> Option<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(format!("{:?}", w.run()));
    });
    rx.recv_timeout(Duration::from_secs(secs)).ok()
}

#[cfg(unix)]
#[test]
fn repair_through_a_link_repairs_the_real_database() {
    let d = dir("pooja-repair-link");
    let real = d.join("real.db");
    db_with_two(&real);
    let link = d.join("link.db");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut bytes = std::fs::read(&real).unwrap();
    bytes.extend([0x5a; 300]);
    std::fs::write(&real, &bytes).unwrap();
    let repaired = vathidb::store::repair(&link).unwrap();
    println!("repair: {:?}", repaired.map(|r| r.kept));
    let link_is_link = std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink();
    let real_opens = open(&real, PASSWORD).map(|s| s.len());
    println!("link still a link: {link_is_link}, real opens: {real_opens:?}");
    assert!(link_is_link && real_opens.is_ok());
}

#[cfg(unix)]
#[test]
fn control_repair_by_the_real_name() {
    let d = dir("pooja-repair-real");
    let real = d.join("real.db");
    db_with_two(&real);
    let mut bytes = std::fs::read(&real).unwrap();
    bytes.extend([0x5a; 300]);
    std::fs::write(&real, &bytes).unwrap();
    vathidb::store::repair(&real).unwrap();
    assert!(open(&real, PASSWORD).is_ok());
}

#[cfg(unix)]
#[test]
fn two_databases_with_non_utf8_names_can_share_a_backup_folder() {
    use std::os::unix::ffi::OsStrExt;
    let d = dir("pooja-non-utf8");
    let a = d.join(std::ffi::OsStr::from_bytes(b"pooja-\xff.db"));
    let b = d.join(std::ffi::OsStr::from_bytes(b"pooja-\xfe.db"));
    db_with_two(&a);
    db_with_two(&b);
    let bk = d.join("backups");
    let first = Backup::new(&a, &bk).run();
    let second = Backup::new(&b, &bk).run();
    println!("first: {first:?}\nsecond: {second:?}");
    assert!(first.is_ok() && second.is_ok());
}

#[cfg(unix)]
#[test]
fn control_two_databases_with_utf8_names_share_a_backup_folder() {
    let d = dir("pooja-utf8");
    let (a, b) = (d.join("pooja-a.db"), d.join("pooja-b.db"));
    db_with_two(&a);
    db_with_two(&b);
    let bk = d.join("backups");
    assert!(Backup::new(&a, &bk).run().is_ok());
    assert!(Backup::new(&b, &bk).run().is_ok());
}

#[cfg(unix)]
#[test]
fn a_pipe_named_like_the_renewals_file_does_not_hang_the_backup() {
    let d = dir("pooja-pipe-renewals");
    let db = d.join("p.db");
    db_with_two(&db);
    mkfifo(&d.join("p.db.renewals"));
    let got = run_within(Backup::new(&db, d.join("bk")), 15);
    println!("backup within 15 s: {got:?}");
    assert!(got.is_some());
}

#[cfg(unix)]
#[test]
fn a_pipe_in_place_of_the_database_does_not_hang_the_verifier() {
    let d = dir("pooja-pipe-db");
    let db = d.join("p.db");
    mkfifo(&db);
    let got = run_within(Verifier::new(&db), 15);
    println!("verifier within 15 s: {got:?}");
    assert!(got.is_some());
}

#[cfg(unix)]
#[test]
fn control_a_missing_database_is_reported_by_the_verifier() {
    let d = dir("pooja-missing-db");
    let got = run_within(Verifier::new(d.join("p.db")), 15);
    println!("verifier: {got:?}");
    assert!(got.is_some_and(|r| r.starts_with("Err")));
}

#[cfg(unix)]
#[test]
fn a_rewrite_keeps_a_read_only_database_read_only() {
    use std::os::unix::fs::PermissionsExt;
    let path = tmp("platform-read-only");
    db_with_two(&path);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    // A password change rewrites the whole file.
    s.change_password(b"Pooja-Gosika-new-73").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o400);
}

#[cfg(unix)]
#[test]
fn a_link_to_nothing_is_refused_not_replaced() {
    let d = dir("platform-dangling");
    let link = d.join("db");
    std::os::unix::fs::symlink(d.join("usb").join("real.db"), &link).unwrap();
    let err = open(&link, PASSWORD).err().unwrap().to_string();
    assert!(err.contains("does not exist"), "{err}");
    assert!(link.is_symlink(), "the link was replaced");
}

#[cfg(unix)]
#[test]
fn a_new_side_file_takes_the_database_owner() {
    use std::os::unix::fs::{MetadataExt, chown};
    // Only root can make a file for another user.
    if std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(1)
        != 0
    {
        return;
    }
    let path = tmp("platform-side-owner");
    db_with_two(&path);
    chown(&path, Some(2001), Some(2001)).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    s.enable_slh(&s.owner_identity()).unwrap();
    s.renew().unwrap();
    let side = std::fs::metadata(s.renewals_path()).unwrap();
    assert_eq!((side.uid(), side.gid()), (2001, 2001));
}
