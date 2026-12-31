//! QA: argument edge cases of the worker commands; ignored tests fail on purpose.

mod common;

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::{tmp, two_records};

fn vathidb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn code(args: &[&str]) -> Option<i32> {
    vathidb(args).status.code()
}

#[test]
fn bad_worker_arguments_are_usage_errors() {
    let db = two_records("qa-cli-args");
    let db = db.to_str().unwrap();
    let dir = tmp("qa-cli-args-dir");
    let dir = dir.to_str().unwrap();
    for args in [
        vec!["backup", db],
        vec!["backup", db, dir, "--keep"],
        vec!["backup", db, dir, "--keep", "many"],
        vec!["backup", db, dir, "--keep", "-1"],
        vec!["backup", db, dir, "--keep", "2", "--keep", "3"],
        vec!["backup", db, "--keep", "2"],
        vec!["health", db, "--backups"],
        vec!["health", db, "--max-bytes", "lots"],
        vec!["health", db, "--size", "1"],
        vec!["watch", db, "soon"],
        vec!["watch", db, "-1"],
        vec!["watch"],
    ] {
        assert_eq!(code(&args), Some(2), "{args:?}");
    }
}

#[test]
fn worker_failures_exit_with_one() {
    let dir = tmp("qa-cli-empty-dir");
    let dir = dir.to_str().unwrap();
    assert_eq!(code(&["restore-test", dir]), Some(1));
    let missing = tmp("qa-cli-missing");
    let missing = missing.to_str().unwrap();
    assert_eq!(code(&["watch", missing, "--once"]), Some(1));
    assert_eq!(code(&["health", missing]), Some(1));
    assert_eq!(code(&["backup", missing, dir]), Some(1));
}

#[test]
fn keep_zero_is_rejected() {
    let db = two_records("qa-cli-keep0");
    let dir = tmp("qa-cli-keep0-dir");
    let args = [
        "backup",
        db.to_str().unwrap(),
        dir.to_str().unwrap(),
        "--keep",
        "0",
    ];
    assert_eq!(code(&args), Some(2));
}

#[test]
fn watch_with_once_after_an_interval_does_not_run_forever() {
    let db = two_records("qa-cli-once");
    let mut child = Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(["watch", db.to_str().unwrap(), "1", "--once"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let mut done = None;
    while start.elapsed() < Duration::from_secs(5) && done.is_none() {
        done = child.try_wait().unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(done.is_some(), "watch kept running");
}
