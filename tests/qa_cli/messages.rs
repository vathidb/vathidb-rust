//! Help, the version, missing arguments, long input and file errors, said plainly.

use std::io::Write;
use std::process::Stdio;

use super::harness::*;

#[test]
fn help_and_version_go_to_stdout_and_succeed() {
    let env = Env::new("msg-help");
    for flag in ["--help", "-h"] {
        let o = env.run_no_stdin(&[flag]);
        assert_eq!(code(&o), 0, "{}", err(&o));
        assert!(out(&o).contains("signer-check"), "{}", out(&o));
    }
    let o = env.run_no_stdin(&["--version"]);
    assert_eq!(code(&o), 0);
    assert!(out(&o).starts_with("vathidb "), "{}", out(&o));
}

#[test]
fn a_missing_argument_count_is_what_is_missing() {
    let env = Env::new("msg-missing");
    let db = env.db("db.json");
    let o = env.run(&["insert", &db, "users", "pooja"], &[PW]);
    assert_usage(&o);
    assert!(err(&o).contains("needs 1 more argument(s)"), "{}", err(&o));
}

#[test]
fn an_endless_password_is_refused_without_a_crash() {
    let env = Env::new("msg-long-pw");
    let db = env.db("db.json");
    let mut child = env
        .command(&["get", &db, "0"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(&vec![b'a'; 100_000]);
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), FAILED, "{}", err(&o));
    assert!(err(&o).contains("too long"), "{}", err(&o));
}

#[test]
fn signer_check_lists_keys_the_allow_file_takes() {
    let env = Env::new("msg-signers");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["signer-check", &db, "--list"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let first = out(&o).lines().next().unwrap().to_owned();
    assert_eq!(
        first.split_whitespace().next().unwrap().len(),
        64,
        "{first}"
    );
    std::fs::write(env.path("signers.txt"), out(&o)).unwrap();
    let o = env.run_no_stdin(&["signer-check", &db, "--allow", "signers.txt"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
}

#[test]
fn file_errors_name_the_file() {
    let env = Env::new("msg-files");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["put", "nodir/x.db", "hi"]);
    assert_failed(&o, "no folder nodir");
    std::fs::write(env.path("taken.key"), b"x").unwrap();
    let o = env.run(&["use-key-file", &db, "taken.key"], &[PW]);
    assert_failed(&o, "taken.key");
    std::fs::write(env.path("plain"), b"x").unwrap();
    let o = env.run_no_stdin(&["backup", &db, "plain"]);
    assert_failed(&o, "plain");
}

#[test]
fn a_key_file_the_database_does_not_use_is_named() {
    let env = Env::new("msg-unused-key");
    let db = env.db("db.json");
    let other = env.db("other.json");
    let o = env.run(&["use-key-file", &other, "other.key"], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run(&["--key-file", "other.key", "get", &db, "0"], &[PW]);
    assert_failed(&o, "does not use a key file");
}

#[test]
fn text_can_come_from_a_file() {
    let env = Env::new("msg-text-file");
    let db = env.db("db.json");
    std::fs::write(env.path("note.txt"), "from Pooja Gosika's file").unwrap();
    let o = env.run(&["put", &db, "--file=note.txt"], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run(&["get", &db, "1"], &[PW]);
    assert_eq!(out(&o).trim(), "from Pooja Gosika's file");
    let o = env.run_no_stdin(&["put", &db, "--file=missing.txt"]);
    assert_failed(&o, "missing.txt");
}

#[test]
fn a_relative_state_folder_is_refused() {
    let env = Env::new("msg-relative-state");
    let o = env
        .command(&["put", "new.db", "hi"])
        .env("VATHIDB_STATE_DIR", "state")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(code(&o), FAILED, "{}", err(&o));
    assert!(err(&o).contains("absolute path"), "{}", err(&o));
}
