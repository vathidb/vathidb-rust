//! A batch on a file from before key slots that writes nothing, fails or is refused leaves the
//! owner keys as they were, so the access log, renewals and the public log still check out.

mod common;

use common::tmp;
use vathidb::signing::Identity;
use vathidb::{Store, VathiDbError};

fn old_file_access_log(fail_batch: bool) -> Result<(), VathiDbError> {
    old_file_access_log_with(if fail_batch { 1 } else { 0 })
}

fn old_file_access_log_with(mode: u8) -> Result<(), VathiDbError> {
    let tag = ["ctl", "fail", "empty", "refused"][mode as usize];
    let path = tmp(&format!("batchold-alog-{tag}"));
    let log = tmp(&format!("batchold-alog-{tag}-log"));
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let file = std::fs::read(&path).unwrap();
    let mut s = Store::options().open(&path, b"fixture-pw").unwrap();
    let pooja = s.owner_identity();
    if mode == 2 {
        s.batch(|_| Ok(())).unwrap();
    }
    if mode == 3 {
        let stranger = Identity::generate();
        let r = s.batch(|b| b.put(&stranger, b"not trusted"));
        assert!(r.is_err());
    }
    if mode == 1 {
        let r = s.batch(|b| {
            b.put(&pooja, b"Pooja")?;
            Err::<(), _>(VathiDbError::Conflict)
        });
        assert!(r.is_err());
    }
    {
        let mut a = s.audited(&log)?;
        a.get(0)?;
    }
    drop(s);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        file,
        "the database file is unchanged"
    );
    let mut s = Store::options().open(&path, b"fixture-pw").unwrap();
    let mut a = s.audited(&log)?;
    a.get(0)?;
    Ok(())
}

#[test]
fn control_old_file_access_log_without_a_batch() {
    old_file_access_log(false).unwrap();
}

#[test]
fn a_failed_batch_on_an_old_file_does_not_spoil_the_access_log() {
    let r = old_file_access_log(true);
    assert!(r.is_ok(), "reopened access log: {r:?}");
}

#[test]
fn an_empty_batch_on_an_old_file_does_not_spoil_the_access_log() {
    let r = old_file_access_log_with(2);
    assert!(r.is_ok(), "reopened access log: {r:?}");
}

#[test]
fn a_batch_of_refused_writes_on_an_old_file_does_not_spoil_the_access_log() {
    let r = old_file_access_log_with(3);
    assert!(r.is_ok(), "reopened access log: {r:?}");
}

fn old_file_after(empty_batch: bool, name: &str) -> (std::path::PathBuf, Store) {
    let tag = if empty_batch { "batch" } else { "ctl" };
    let path = tmp(&format!("batchold-{name}-{tag}"));
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    let mut s = Store::options().open(&path, b"fixture-pw").unwrap();
    if empty_batch {
        s.batch(|_| Ok(())).unwrap();
    }
    (path, s)
}

fn renew_then_reopen(empty_batch: bool) -> Result<usize, VathiDbError> {
    let (path, mut s) = old_file_after(empty_batch, "renew");
    s.renew()?;
    drop(s);
    let s = Store::options().open(&path, b"fixture-pw").unwrap();
    Ok(s.renewals()?.len())
}

#[test]
fn control_renewal_on_an_old_file() {
    assert_eq!(renew_then_reopen(false).unwrap(), 1);
}

#[test]
fn a_renewal_made_after_an_empty_batch_still_checks_out() {
    let r = renew_then_reopen(true);
    assert!(matches!(r, Ok(1)), "renewals after reopen: {r:?}");
}

fn publish_then_reopen(empty_batch: bool) -> Result<(), VathiDbError> {
    let (path, s) = old_file_after(empty_batch, "publish");
    let dir = tmp(&format!("batchold-publog-{empty_batch}"));
    s.publish(&dir)?;
    drop(s);
    let mut s = Store::options().open(&path, b"fixture-pw").unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika")?;
    s.publish(&dir)?;
    Ok(())
}

#[test]
fn control_publish_on_an_old_file() {
    publish_then_reopen(false).unwrap();
}

#[test]
fn a_public_log_entry_made_after_an_empty_batch_can_be_extended() {
    let r = publish_then_reopen(true);
    assert!(r.is_ok(), "second publish: {r:?}");
}
