//! Tamper drill: changes made to a copy without keys are caught, and the file is never touched.

mod common;

use std::process::Command;

use common::{PASSWORD, two_records};
use vathidb::workers::{TamperDrill, Worker};

fn pooja_db(name: &str) -> std::path::PathBuf {
    let path = two_records(name);
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", b"Pooja Gosika")
        .unwrap();
    path
}

#[test]
fn the_drill_never_writes_to_the_file() {
    let path = pooja_db("drill-readonly");
    let before = std::fs::read(&path).unwrap();
    let _ = TamperDrill::new(&path).rounds(100).run();
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn every_change_is_caught() {
    let path = pooja_db("drill-ok");
    let msg = TamperDrill::new(&path).rounds(2000).run().unwrap();
    assert!(msg.starts_with("ok: 2000 change(s) tried"), "{msg}");
}

#[test]
fn a_file_that_is_already_broken_is_reported() {
    let path = two_records("drill-broken");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(20);
    std::fs::write(&path, bytes).unwrap();
    assert!(TamperDrill::new(&path).run().is_err());
}

#[test]
fn the_command_needs_no_password_and_checks_its_arguments() {
    let path = two_records("drill-cli");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_vathidb"))
            .arg("tamper-drill")
            .arg(&path)
            .args(args)
            .output()
            .unwrap()
    };
    assert_ne!(run(&["--rounds", "20"]).status.code(), Some(2));
    assert_eq!(run(&["--rounds", "0"]).status.code(), Some(2));
    assert_eq!(run(&["--rounds"]).status.code(), Some(2));
}

#[test]
fn the_drill_runs_on_format_1_and_2_files() {
    for fixture in ["v1.json", "v2.json"] {
        let path =
            std::env::temp_dir().join(format!("vathidb-drill-{fixture}-{}", std::process::id()));
        std::fs::copy(format!("tests/fixtures/{fixture}"), &path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let run = TamperDrill::new(&path).rounds(40).run();
        assert!(run.is_ok(), "{fixture}: {run:?}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
