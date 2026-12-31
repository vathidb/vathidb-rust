//! Crashes that zero the last page, files changed while open, links to the database, and a
//! panic inside a batch: each leaves the database correct and openable.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, open, tmp, two_records};
use vathidb::store::{audit_file, checkpoint_path};

const NEW_PASSWORD: &[u8] = b"Gosika's second long passphrase";

/// Pooja's two records under one commit, so record 0 is not the last of its commit.
fn one_commit(name: &str) -> std::path::PathBuf {
    let path = two_records(name);
    let _ = fs::remove_file(checkpoint_path(&path));
    open(&path, PASSWORD).unwrap().add_recovery_key().unwrap();
    path
}

fn change_time_of_record_0(path: &Path) {
    let before = fs::metadata(path).unwrap().len();
    edit_entries(path, |e| {
        let i = nth_of(e, "record", 0);
        e[i]["time"] = 1.into();
    });
    assert_eq!(fs::metadata(path).unwrap().len(), before);
}

#[test]
fn a_checkpoint_never_vouches_for_bytes_changed_while_open() {
    let path = one_commit("ckpt-changed-while-open");
    let mut s = open(&path, PASSWORD).unwrap();
    let real = s.time_of(0);
    change_time_of_record_0(&path);
    s.checkpoint().unwrap();
    drop(s);
    if let Ok(s) = open(&path, PASSWORD) {
        assert_eq!(s.time_of(0), real, "a changed record was accepted");
    }
}

#[test]
fn a_write_whose_last_page_was_zeroed_by_a_crash_is_only_dropped() {
    let path = tmp("zeroed-last-page");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    let before = fs::metadata(&path).unwrap().len() as usize;
    s.put(&me, b"Pooja Gosika").unwrap();
    drop(s);
    let mut bytes = fs::read(&path).unwrap();
    bytes[(before + 12).next_multiple_of(4096)..].fill(0);
    fs::write(&path, &bytes).unwrap();
    assert_eq!(audit_file(&path).unwrap().hashes.len(), 1);
    assert_eq!(open(&path, PASSWORD).unwrap().len(), 1);
}

#[test]
fn a_password_change_through_a_link_changes_the_real_file() {
    let real = two_records("link-real");
    let link = tmp("link-to-real");
    symlink(&real, &link).unwrap();
    open(&link, PASSWORD)
        .unwrap()
        .change_password(NEW_PASSWORD)
        .unwrap();
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        open(&real, PASSWORD).is_err(),
        "the old password still opens it"
    );
    let mut s = open(&link, NEW_PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"from Gosika").unwrap();
    drop(s);
    assert_eq!(open(&real, NEW_PASSWORD).unwrap().len(), 3);
}

#[test]
fn publish_never_writes_through_a_planted_link() {
    let path = two_records("publish-link");
    let dir = tmp("publish-link-log");
    let mut s = open(&path, PASSWORD).unwrap();
    s.publish(&dir).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    symlink(&path, dir.join("1.checkpoint.vathidb-tmp")).unwrap();
    s.publish(&dir).unwrap();
    drop(s);
    assert_eq!(open(&path, PASSWORD).unwrap().len(), 3);
}

#[test]
fn a_panic_inside_a_batch_keeps_none_of_it_and_later_writes_are_saved() {
    let path = two_records("batch-panic");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        let _ = s.batch(|b| {
            b.put(&me, b"Pooja in a batch")?;
            panic!("the caller's own code failed");
            #[allow(unreachable_code)]
            Ok(())
        });
    }));
    assert!(caught.is_err());
    assert_eq!(s.len(), 2, "part of the batch was kept");
    s.put(&me, b"after the panic").unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    drop(s);
    let s = open(&path, NEW_PASSWORD).unwrap();
    assert_eq!(s.len(), 3);
    assert!(audit_file(&path).is_ok());
}
