//! Signed access log: reads and admin actions are logged, and any edit to the log is caught.

mod common;

use std::fs;
use std::path::PathBuf;

use common::{PASSWORD, two_records};
use vathidb::VathiDbError;
use vathidb::access::verify_access_log;

fn log_path(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vathidb-{name}-{}.access", std::process::id()));
    let _ = fs::remove_file(&p);
    p
}

/// A database with two records and an access log of open, get, sql and change_password.
fn logged(name: &str) -> (vathidb::Store, PathBuf) {
    let mut s = common::open(two_records(name), PASSWORD).unwrap();
    let log = log_path(name);
    let mut a = s.audited(&log).unwrap();
    assert_eq!(*a.get(1).unwrap(), b"second");
    a.sql("SELECT name FROM people WHERE name = 'Pooja Gosika'")
        .unwrap();
    a.change_password(b"Pooja-new-strong-pass-77").unwrap();
    (s, log)
}

type Attack = (&'static str, fn(&mut Vec<String>));

fn edit_lines(path: &PathBuf, change: impl FnOnce(&mut Vec<String>)) {
    let mut lines: Vec<String> = fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    change(&mut lines);
    fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[test]
fn reads_and_admin_actions_are_logged_in_order_with_details_hidden() {
    let (mut s, log) = logged("access-order");
    let text = fs::read_to_string(&log).unwrap();
    assert!(!text.contains("Pooja Gosika"), "details must be encrypted");
    let (events, head) = verify_access_log(&log, &s.owner_identity().public()).unwrap();
    let actions: Vec<_> = events.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["open", "get", "sql", "change_password"]);
    assert_eq!(head.count, 4);
    let a = s.audited(&log).unwrap();
    let (lines, _) = a.read_log(&log).unwrap();
    assert_eq!(lines[1].1, "1");
    assert!(lines[2].1.contains("Pooja Gosika"));
    assert_eq!(lines[4].0.action, "open");
}

#[test]
fn changed_removed_reordered_or_cut_lines_are_caught() {
    let (mut s, log) = logged("access-tamper");
    let signer = s.owner_identity().public();
    let original = fs::read_to_string(&log).unwrap();
    let attacks: [Attack; 3] = [
        ("change", |l| l[1] = l[1].replace("\"get\"", "\"put\"")),
        ("remove", |l| drop(l.remove(1))),
        ("reorder", |l| l.swap(1, 2)),
    ];
    for (name, attack) in attacks {
        fs::write(&log, &original).unwrap();
        edit_lines(&log, attack);
        let err = verify_access_log(&log, &signer).unwrap_err();
        assert!(
            matches!(err, VathiDbError::AccessLogTampered(1)),
            "{name}: {err}"
        );
        assert!(matches!(
            s.audited(&log).err(),
            Some(VathiDbError::AccessLogTampered(1))
        ));
    }
    fs::write(&log, &original).unwrap();
    let (_, full) = verify_access_log(&log, &signer).unwrap();
    edit_lines(&log, |l| drop(l.pop()));
    let (_, cut) = verify_access_log(&log, &signer).unwrap();
    assert_ne!(cut, full, "a cut-off tail shows in the head");
}

#[test]
fn another_database_cannot_sign_into_the_log() {
    let (_, log) = logged("access-owner");
    let other = common::open(two_records("access-other"), PASSWORD).unwrap();
    let err = verify_access_log(&log, &other.owner_identity().public()).unwrap_err();
    assert!(matches!(err, VathiDbError::AccessLogTampered(0)));
}

#[test]
fn log_keeps_verifying_after_key_rotation() {
    let (mut s, log) = logged("access-rotate");
    s.audited(&log)
        .unwrap()
        .rotate_keys(b"Pooja-new-strong-pass-77")
        .unwrap();
    let path =
        std::env::temp_dir().join(format!("vathidb-access-rotate-{}.json", std::process::id()));
    drop(s);
    let mut s = common::open(path, b"Pooja-new-strong-pass-77").unwrap();
    let mut a = s.audited(&log).unwrap();
    a.get(0).unwrap();
    let (lines, head) = a.read_log(&log).unwrap();
    assert_eq!(
        head.count, 9,
        "the new owner starts its epoch with a line of its own"
    );
    assert_eq!(lines[5].0.action, "rotate_keys");
    assert_eq!(lines[6].0.action, "key_epoch");
    assert_eq!(lines[1].1, "1");
}

#[test]
fn a_last_line_with_its_signature_in_capitals_is_not_accepted() {
    let (s, log) = logged("access-capitals");
    let signer = s.owner_identity().public();
    let (events, _) = verify_access_log(&log, &signer).unwrap();
    edit_lines(&log, |l| {
        let last = l.last_mut().unwrap();
        let at = last.find("\"sig\":\"").unwrap() + 7;
        let upper: String = last[at..at + 16].to_uppercase();
        last.replace_range(at..at + 16, &upper);
    });
    let checked = verify_access_log(&log, &signer).map(|(e, _)| e.len());
    assert!(checked.is_err() || checked.unwrap() < events.len());
}
