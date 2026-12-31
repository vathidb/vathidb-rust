//! Backups hold only committed states, and the newest backup is the most recent one made,
//! whatever the database names in the folder.

mod common;

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use common::log::edit_entries;
use common::{tmp, two_records};
use vathidb::workers::{Backup, RestoreTester, Worker, backups};

/// An empty backup folder for one test.
fn folder(name: &str) -> PathBuf {
    let dir = tmp(name);
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn a_write_after_the_last_commit_is_left_out_of_the_backup() {
    let path = two_records("bk-order-uncommitted");
    // Pooja's second record is written but its commit never was.
    edit_entries(&path, |e| {
        e.pop();
    });
    let dir = folder("bk-order-uncommitted-dir");
    Backup::new(&path, &dir).run().unwrap();
    let saved = fs::read(backups(&dir).unwrap().last().unwrap()).unwrap();
    assert!(saved.len() < fs::read(&path).unwrap().len());
    RestoreTester::new(&dir).run().unwrap();
}

#[test]
fn the_newest_backup_is_the_most_recent_not_the_last_name() {
    let dir = folder("bk-order-names-dir");
    let z = two_records("bk-order-z.db");
    let a = two_records("bk-order-a.db");
    Backup::new(&z, &dir).run().unwrap();
    std::thread::sleep(Duration::from_millis(5));
    Backup::new(&a, &dir).run().unwrap();
    let newest = backups(&dir).unwrap().pop().unwrap();
    assert!(newest.to_string_lossy().contains("bk-order-a.db"));
    // Damage the most recent backup: the tester must look at it and fail.
    let bytes = fs::read(&newest).unwrap();
    fs::write(&newest, &bytes[..bytes.len() - 10]).unwrap();
    assert!(RestoreTester::new(&dir).run().is_err());
}

#[test]
fn pruning_keeps_each_databases_own_backups() {
    let dir = folder("bk-order-prune-dir");
    let pooja = two_records("bk-order-pooja.db");
    let gosika = two_records("bk-order-gosika.db");
    Backup::new(&pooja, &dir).keep(1).run().unwrap();
    std::thread::sleep(Duration::from_millis(5));
    Backup::new(&gosika, &dir).keep(1).run().unwrap();
    assert_eq!(backups(&dir).unwrap().len(), 2);
}
