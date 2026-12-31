//! End-to-end tests of the CLI binary, with the password piped on stdin.

mod common;

use std::io::Write;
use std::process::{Command, Output, Stdio};

use common::tmp;

/// A password strong enough for a new database.
const PW: &str = "Tq8-vexed-Lunar-orbit-51";

/// Run the CLI with `password` piped on stdin.
fn vathidb(args: &[&str], password: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(args)
        .env(
            "VATHIDB_STATE_DIR",
            std::env::temp_dir().join("vathidb-cli-state"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The CLI may exit before reading stdin (e.g. on bad arguments), so a closed pipe is fine.
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{password}\n").as_bytes());
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

#[test]
fn put_get_verify_with_piped_password() {
    let db = tmp("cli");
    let db = db.to_str().unwrap();
    assert_eq!(
        stdout(&vathidb(&["put", db, "hello"], PW)),
        "stored record 0"
    );
    assert_eq!(stdout(&vathidb(&["get", db, "0"], PW)), "hello");
    assert!(stdout(&vathidb(&["verify", db], PW)).starts_with("ok: 1 records"));
}

#[test]
fn wrong_password_fails() {
    let db = tmp("cli-wrong");
    let db = db.to_str().unwrap();
    vathidb(&["put", db, "hello"], PW);
    assert_eq!(vathidb(&["get", db, "0"], "nope").status.code(), Some(1));
}

#[test]
fn empty_password_is_rejected() {
    let db = tmp("cli-empty");
    let out = vathidb(&["put", db.to_str().unwrap(), "hello"], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(!db.exists());
}

#[test]
fn bad_arguments_exit_with_usage_before_asking_for_password() {
    let db = tmp("cli-usage");
    let db = db.to_str().unwrap();
    assert_eq!(vathidb(&["get", db, "abc"], PW).status.code(), Some(2));
    assert_eq!(vathidb(&["bogus", db], PW).status.code(), Some(2));
    assert_eq!(vathidb(&["put", db], PW).status.code(), Some(2));
}

#[test]
fn cli_detects_restored_older_copy() {
    let db = tmp("cli-rollback");
    let path = db.to_str().unwrap();
    vathidb(&["put", path, "first"], PW);
    let old = std::fs::read(&db).unwrap();
    vathidb(&["put", path, "second"], PW);
    std::fs::write(&db, old).unwrap();
    let out = vathidb(&["verify", path], PW);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("rollback detected"));
}

#[test]
fn document_commands_round_trip() {
    let db = tmp("cli-docs");
    let db = db.to_str().unwrap();
    assert!(
        stdout(&vathidb(&["insert", db, "users", "pooja", "v1"], PW))
            .starts_with("inserted users/pooja")
    );
    assert!(
        stdout(&vathidb(&["insert", db, "users", "pooja-gosika", "b"], PW))
            .starts_with("inserted users/pooja-gosika")
    );
    assert!(
        stdout(&vathidb(&["update", db, "users", "pooja", "v2"], PW))
            .starts_with("updated users/pooja")
    );
    assert_eq!(stdout(&vathidb(&["doc", db, "users", "pooja"], PW)), "v2");
    assert_eq!(
        stdout(&vathidb(&["keys", db, "users"], PW)),
        "pooja\npooja-gosika"
    );
    assert_eq!(stdout(&vathidb(&["collections", db], PW)), "users");
    assert!(
        stdout(&vathidb(&["delete", db, "users", "pooja-gosika"], PW))
            .starts_with("deleted users/pooja-gosika")
    );
    assert_eq!(
        stdout(&vathidb(&["history", db, "users", "pooja-gosika"], PW)),
        "1\n3"
    );
    assert_eq!(
        vathidb(&["doc", db, "users", "pooja-gosika"], PW)
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn document_commands_check_arguments_before_the_password() {
    let db = tmp("cli-docs-usage");
    let db = db.to_str().unwrap();
    assert_eq!(vathidb(&["insert", db, "users"], PW).status.code(), Some(2));
    assert_eq!(vathidb(&["doc", db], PW).status.code(), Some(2));
}

#[test]
fn weak_password_cannot_create_a_database() {
    for weak in ["pw", "password1234", "qwertyuiop123"] {
        let db = tmp("cli-weak");
        let out = vathidb(&["put", db.to_str().unwrap(), "hello"], weak);
        assert_eq!(out.status.code(), Some(1), "{weak} was accepted");
        assert!(String::from_utf8_lossy(&out.stderr).contains("too weak"));
        assert!(!db.exists());
    }
}

#[test]
fn password_change_and_recovery() {
    const NEW: &str = "Mossy-kettle-Draft-97-quill";
    let db = tmp("cli-passwd");
    let db = db.to_str().unwrap();
    vathidb(&["put", db, "hello"], PW);
    let key = stdout(&vathidb(&["recovery-key", db], PW))
        .lines()
        .last()
        .unwrap()
        .to_string();
    let changed = vathidb(
        &["passwd", db],
        &format!(
            "{PW}
{NEW}"
        ),
    );
    assert_eq!(stdout(&changed), "password changed");
    assert_eq!(vathidb(&["get", db, "0"], PW).status.code(), Some(1));
    assert_eq!(stdout(&vathidb(&["get", db, "0"], NEW)), "hello");
    let recovered = vathidb(
        &["recover", db],
        &format!(
            "{key}
{PW}"
        ),
    );
    assert_eq!(stdout(&recovered), "password changed");
    assert_eq!(stdout(&vathidb(&["get", db, "0"], PW)), "hello");
}

#[test]
fn recovery_key_split_into_shares_opens_with_any_two() {
    const NEW: &str = "Mossy-kettle-Draft-97-quill";
    let db = tmp("cli-shares");
    let db = db.to_str().unwrap();
    vathidb(&["put", db, "Pooja Gosika"], PW);
    let out = stdout(&vathidb(&["recovery-key", db, "--split", "2/3"], PW));
    let shares: Vec<&str> = out.lines().filter_map(|l| l.split(": ").nth(1)).collect();
    assert_eq!(shares.len(), 3, "{out}");
    let recovered = vathidb(
        &["recover", db],
        &format!("{}\n{}\n{NEW}", shares[2], shares[0]),
    );
    assert_eq!(stdout(&recovered), "password changed");
    assert_eq!(stdout(&vathidb(&["get", db, "0"], NEW)), "Pooja Gosika");
    let bad = vathidb(&["recovery-key", db, "--split", "1/3"], NEW);
    assert_eq!(bad.status.code(), Some(2), "a bad split is a usage error");
    // The shares still open it: the bad split replaced nothing.
    let again = vathidb(
        &["recover", db],
        &format!("{}\n{}\n{PW}", shares[1], shares[2]),
    );
    assert_eq!(stdout(&again), "password changed");
}

#[test]
fn access_commands_need_an_existing_database() {
    let db = tmp("cli-passwd-missing");
    let out = vathidb(&["passwd", db.to_str().unwrap()], PW);
    assert_eq!(out.status.code(), Some(1));
    assert!(!db.exists());
}

#[test]
fn a_key_file_is_required_once_turned_on_and_can_be_dropped() {
    let db = tmp("cli-keyfile");
    let key = db.with_extension("key");
    let _ = std::fs::remove_file(&key);
    let (db_s, key_s) = (db.to_str().unwrap(), key.to_str().unwrap());
    assert!(vathidb(&["put", db_s, "from Pooja"], PW).status.success());
    assert!(vathidb(&["use-key-file", db_s, key_s], PW).status.success());
    let without = vathidb(&["get", db_s, "0"], PW);
    assert!(!without.status.success());
    assert!(String::from_utf8_lossy(&without.stderr).contains("key file"));
    let with = vathidb(&["--key-file", key_s, "get", db_s, "0"], PW);
    assert_eq!(stdout(&with), "from Pooja");
    assert!(
        vathidb(&["--key-file", key_s, "drop-key-file", db_s], PW)
            .status
            .success()
    );
    assert_eq!(stdout(&vathidb(&["get", db_s, "0"], PW)), "from Pooja");
    let _ = std::fs::remove_file(&key);
}

#[test]
fn enable_slh_signs_new_records_three_ways() {
    let db = tmp("cli-slh");
    let db_s = db.to_str().unwrap();
    assert!(vathidb(&["put", db_s, "first"], PW).status.success());
    assert!(vathidb(&["enable-slh", db_s], PW).status.success());
    assert!(vathidb(&["put", db_s, "from Pooja"], PW).status.success());
    assert_eq!(stdout(&vathidb(&["get", db_s, "1"], PW)), "from Pooja");
    assert!(stdout(&vathidb(&["verify", db_s], PW)).starts_with("ok"));
}

#[test]
fn watch_checks_a_database_without_the_password() {
    let db = tmp("cli-watch");
    let db_s = db.to_str().unwrap();
    assert!(vathidb(&["put", db_s, "from Pooja"], PW).status.success());
    let out = vathidb(&["watch", db_s, "--once"], "");
    assert_eq!(stdout(&out), "ok: 1 records verified, 1 new");
    std::fs::write(&db, b"VATHILOG garbage").unwrap();
    assert!(!vathidb(&["watch", db_s, "--once"], "").status.success());
}
