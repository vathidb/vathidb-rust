//! Workers notice missing backups, files that are not databases and weak password settings.

mod common;

use std::fs;

use common::{PASSWORD, tmp, two_records};
use vathidb::KdfParams;
use vathidb::workers::{Backup, Health, KeyKeeper, Worker, backups};

#[test]
fn the_clerk_saves_again_when_its_backups_are_gone() {
    let path = two_records("qm-wipe");
    let dir = tmp("qm-wipe-dir");
    let _ = fs::remove_dir_all(&dir);
    let mut clerk = Backup::new(&path, &dir);
    clerk.run().unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let msg = clerk.run().unwrap();
    let found = backups(&dir).unwrap().len();
    assert_eq!(found, 1, "no backup exists, but the clerk said: {msg}");
}

#[test]
fn health_rejects_a_folder_and_an_empty_file() {
    let dir = tmp("qm-hl-odd");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let empty = dir.join("pooja.vathidb");
    fs::write(&empty, b"").unwrap();
    assert!(
        Health::new(&empty).run().is_err(),
        "an empty file is not a database"
    );
    assert!(
        Health::new(&dir).run().is_err(),
        "a folder is not a database"
    );
}

#[test]
fn the_keeper_reports_fewer_passes_than_the_minimum() {
    let path = two_records("qm-kdf");
    common::open(&path, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    // The file uses the weakest passes and lanes; this minimum asks for more of both.
    let strict = KdfParams {
        iterations: KdfParams::MINIMUM.iterations + 1,
        parallelism: KdfParams::MINIMUM.parallelism + 1,
        ..KdfParams::MINIMUM
    };
    let result = KeyKeeper::new(&path).min_kdf(strict).run();
    assert!(
        result.is_err(),
        "weaker passes and lanes passed: {result:?}"
    );
}
