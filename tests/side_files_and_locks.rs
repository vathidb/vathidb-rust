//! Access log lines that don't show how long a read was, work refused before the first save,
//! and a lock path that is not a file.

mod common;

use std::fs;

use common::{PASSWORD, tmp, two_records};

#[test]
fn access_log_lines_do_not_show_the_length_of_what_was_read() {
    let path = two_records("pooja-log-pad");
    let log = tmp("pooja-log-pad-log");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let mut a = s.audited(&log).unwrap();
    a.sql("SELECT name FROM people").unwrap();
    a.sql("SELECT name FROM people WHERE name = 'Pooja Gosika' OR name = 'Gosika'")
        .unwrap();
    let text = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let (short, long) = (lines[lines.len() - 2], lines[lines.len() - 1]);
    let detail = |l: &str| {
        serde_json::from_str::<serde_json::Value>(l).unwrap()["detail"]
            .as_str()
            .unwrap()
            .len()
    };
    assert_eq!(detail(short), detail(long));
    let (read, _) = a.read_log(&log).unwrap();
    assert_eq!(
        read.last().unwrap().1,
        "SELECT name FROM people WHERE name = 'Pooja Gosika' OR name = 'Gosika'"
    );
}

#[test]
fn publishing_or_renewing_before_the_first_save_is_refused() {
    let path = tmp("pooja-unsaved");
    let mut s = common::open(&path, PASSWORD).unwrap();
    assert!(s.publish(&tmp("pooja-unsaved-log")).is_err());
    assert!(s.renew().is_err());
    let me = s.owner_identity();
    s.put(&me, b"first").unwrap();
    s.renew().unwrap();
}

#[cfg(unix)]
#[test]
fn a_pipe_with_the_lock_files_name_is_an_error_not_a_hang() {
    let path = two_records("pooja-lock-pipe");
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    let _ = fs::remove_file(&lock);
    let made = std::process::Command::new("mkfifo").arg(&lock).status();
    if !made.is_ok_and(|s| s.success()) {
        return;
    }
    let err = common::open(&path, PASSWORD).err().unwrap();
    assert!(err.to_string().contains("not a regular file"), "{err}");
    fs::remove_file(&lock).unwrap();
}
