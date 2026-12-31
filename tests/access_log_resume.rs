//! A session start checks only lines added since the last, and still catches an edit to any earlier line.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{PASSWORD, two_records};
use vathidb::VathiDbError;

fn mark(log: &Path) -> PathBuf {
    PathBuf::from(format!("{}.checked", log.display()))
}

#[test]
fn a_later_session_resumes_and_an_earlier_edit_is_still_caught() {
    let mut s = common::open(two_records("access-resume"), PASSWORD).unwrap();
    let log = std::env::temp_dir().join(format!(
        "vathidb-access-resume-{}.access",
        std::process::id()
    ));
    let _ = (fs::remove_file(&log), fs::remove_file(mark(&log)));
    for _ in 0..3 {
        let mut a = s.audited(&log).unwrap();
        assert_eq!(*a.get(1).unwrap(), b"second");
    }
    assert!(mark(&log).exists());
    let original = fs::read_to_string(&log).unwrap();
    // An edit inside the part the mark covers changes its bytes, so the whole log is checked again.
    fs::write(&log, original.replacen("\"get\"", "\"put\"", 1)).unwrap();
    assert!(matches!(
        s.audited(&log).err(),
        Some(VathiDbError::AccessLogTampered(1))
    ));
    // A forged mark fails its seal and costs only a full check.
    fs::write(&log, &original).unwrap();
    let forged = fs::read_to_string(mark(&log))
        .unwrap()
        .replacen(' ', "0 ", 1);
    fs::write(mark(&log), forged).unwrap();
    assert!(s.audited(&log).is_ok());
    // No mark at all is the same.
    fs::remove_file(mark(&log)).unwrap();
    assert!(s.audited(&log).is_ok());
}
