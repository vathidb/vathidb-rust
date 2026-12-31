//! A store behind the file when it publishes or reads renewals, an unsigned last checkpoint,
//! renewals out of order, a damaged checkpoint file, and roots of earlier commits.

mod common;

use std::fs;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, tmp, two_records};
use vathidb::VathiDbError;
use vathidb::store::{CheckpointCheck, audit_file};

#[test]
fn a_store_behind_the_file_gets_conflict_when_it_publishes_or_reads_renewals() {
    let path = two_records("pooja-behind-publish");
    let dir = tmp("pooja-behind-publish-log");
    let behind = common::open(&path, PASSWORD).unwrap();
    let mut ahead = common::open(&path, PASSWORD).unwrap();
    let me = ahead.owner_identity();
    ahead.put(&me, b"third").unwrap();
    ahead.publish(&dir).unwrap();
    ahead.renew().unwrap();
    assert!(matches!(behind.publish(&dir), Err(VathiDbError::Conflict)));
    assert!(matches!(behind.renewals(), Err(VathiDbError::Conflict)));
}

#[test]
fn publishing_on_a_log_whose_last_checkpoint_lost_its_signature_is_refused() {
    let path = two_records("pooja-unsigned-log");
    let dir = tmp("pooja-unsigned-log-dir");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.publish(&dir).unwrap();
    let first = dir.join("0.checkpoint");
    let text = fs::read_to_string(&first).unwrap();
    let body = &text[..text.rfind("\n\n").unwrap() + 1];
    fs::write(&first, format!("{body}\n")).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"third").unwrap();
    assert!(s.publish(&dir).is_err());
}

#[test]
fn renewals_moved_out_of_order_are_refused() {
    let path = two_records("pooja-renew-order");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.renew().unwrap();
    s.put(&me, b"third").unwrap();
    s.renew().unwrap();
    let file = s.renewals_path();
    let text = fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    fs::write(&file, format!("{}\n{}\n", lines[1], lines[0])).unwrap();
    assert!(s.renewals().is_err());
}

#[test]
fn a_damaged_checkpoint_is_told_apart_from_an_old_one() {
    let path = two_records("pooja-bad-checkpoint");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.checkpoint().unwrap();
    drop(s);
    let mut name = path.as_os_str().to_owned();
    name.push(".vathidb-ckpt");
    let mut bytes = fs::read(&name).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    fs::write(&name, bytes).unwrap();
    let s = vathidb::Store::options()
        .kdf(vathidb::KdfParams::MINIMUM)
        .full_verify(true)
        .open(&path, PASSWORD)
        .unwrap();
    assert!(matches!(
        s.check_checkpoint().unwrap(),
        CheckpointCheck::Unreadable
    ));
}

#[test]
fn a_changed_root_in_an_earlier_commit_fails_the_keyless_check() {
    let path = two_records("pooja-early-root");
    edit_entries(&path, |e| {
        let first = nth_of(e, "commit", 1);
        e[first]["root"] = "00".repeat(32).into();
    });
    assert!(audit_file(&path).is_err());
}
