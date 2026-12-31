//! CLI journeys end to end: backups, repairs, members, key programs and publish.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PW: &str = "four random words kept secret";
const PW2: &str = "five other random words here";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "vathidb-cli-journeys-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cli(state: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(args)
        .env("VATHIDB_STATE_DIR", state)
        .env_remove("VATHIDB_WITNESS")
        .env_remove("VATHIDB_TRUST")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Run with stdout closed by the reader before anything is printed.
fn cli_closed_stdout(state: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(args)
        .env("VATHIDB_STATE_DIR", state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

#[test]
fn recovery_key_with_key_file_and_closed_stdout_must_fail() {
    let d = dir("rk-pipe");
    let (db, st, key) = (d.join("db"), d.join("state"), d.join("k").join("db.key"));
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    assert!(
        cli(&st, &["put", s(&db), "Pooja"], &format!("{PW}\n{PW}\n"))
            .status
            .success()
    );
    assert!(
        cli(&st, &["use-key-file", s(&db), s(&key)], &format!("{PW}\n"))
            .status
            .success()
    );
    let o = cli_closed_stdout(
        &st,
        &["--key-file", s(&key), "recovery-key", s(&db)],
        &format!("{PW}\n"),
    );
    // Nobody saw the new key, and the slot was replaced: this must not be a success.
    assert!(
        !o.status.success(),
        "exit 0 although the new recovery key was never shown; stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn recover_with_a_changing_key_command_must_be_refused() {
    let d = dir("recover-cmd");
    let (db, st) = (d.join("db"), d.join("state"));
    let prog = d.join("rnd.sh");
    std::fs::write(
        &prog,
        "#!/bin/sh\nread c\nhead -c32 /dev/urandom | od -An -tx1 | tr -d ' \\n'\necho\n",
    )
    .unwrap();
    std::fs::set_permissions(&prog, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert!(
        cli(&st, &["put", s(&db), "Pooja"], &format!("{PW}\n{PW}\n"))
            .status
            .success()
    );
    let rk = out(&cli(&st, &["recovery-key", s(&db)], &format!("{PW}\n")));
    let rk = rk.lines().last().unwrap().to_owned();
    let o = cli(
        &st,
        &["--key-command", s(&prog), "recover", s(&db)],
        &format!("{rk}\n{PW2}\n"),
    );
    // use-key-command asks twice and refuses such a program; recover takes it unchecked.
    assert!(
        !o.status.success(),
        "recover accepted a key program whose answer changes: {}",
        out(&o)
    );
}

#[test]
fn backup_saves_renewals_made_after_the_last_backup() {
    let d = dir("renew-backup");
    let (db, st, bk) = (d.join("db"), d.join("state"), d.join("bk"));
    assert!(
        cli(&st, &["put", s(&db), "Pooja"], &format!("{PW}\n{PW}\n"))
            .status
            .success()
    );
    assert!(
        cli(&st, &["enable-slh", s(&db)], &format!("{PW}\n"))
            .status
            .success()
    );
    assert!(
        cli(&st, &["put", s(&db), "Gosika"], &format!("{PW}\n"))
            .status
            .success()
    );
    assert!(cli(&st, &["backup", s(&db), s(&bk)], "").status.success());
    assert!(
        cli(&st, &["renew", s(&db)], &format!("{PW}\n"))
            .status
            .success()
    );
    assert!(d.join("db.renewals").exists());
    let o = cli(&st, &["backup", s(&db), s(&bk)], "");
    let saved = std::fs::read_dir(&bk)
        .unwrap()
        .any(|e| e.unwrap().path().to_string_lossy().ends_with(".renewals"));
    assert!(saved, "backup said `{}` and left the renewals out", out(&o));
}

#[test]
fn a_second_repair_keeps_the_first_damaged_copy() {
    let d = dir("repair-twice");
    let (db, st) = (d.join("db"), d.join("state"));
    assert!(
        cli(&st, &["put", s(&db), "Pooja"], &format!("{PW}\n{PW}\n"))
            .status
            .success()
    );
    let mut f = std::fs::OpenOptions::new().append(true).open(&db).unwrap();
    f.write_all(&[0x55; 100]).unwrap();
    drop(f);
    assert!(cli(&st, &["repair", s(&db)], "").status.success());
    let first = std::fs::read(d.join("db.damaged")).unwrap();
    let mut f = std::fs::OpenOptions::new().append(true).open(&db).unwrap();
    f.write_all(&[0x66; 50]).unwrap();
    drop(f);
    assert!(cli(&st, &["repair", s(&db)], "").status.success());
    let kept_somewhere = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| std::fs::read(e.unwrap().path()).ok())
        .any(|b| b == first);
    assert!(
        kept_somewhere,
        "the first repair's damaged copy was overwritten"
    );
}

#[test]
fn restore_test_notices_damaged_backup_renewals() {
    let d = dir("renew-restore");
    let (db, st, bk) = (d.join("db"), d.join("state"), d.join("bk"));
    assert!(
        cli(&st, &["put", s(&db), "Pooja"], &format!("{PW}\n{PW}\n"))
            .status
            .success()
    );
    assert!(
        cli(&st, &["enable-slh", s(&db)], &format!("{PW}\n"))
            .status
            .success()
    );
    assert!(
        cli(&st, &["put", s(&db), "Gosika"], &format!("{PW}\n"))
            .status
            .success()
    );
    assert!(
        cli(&st, &["renew", s(&db)], &format!("{PW}\n"))
            .status
            .success()
    );
    assert!(cli(&st, &["backup", s(&db), s(&bk)], "").status.success());
    let r = std::fs::read_dir(&bk)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".renewals"))
        .unwrap();
    let mut b = std::fs::read(&r).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 1;
    std::fs::write(&r, b).unwrap();
    // Restoring as the README says (copy <backup>.renewals to db.renewals) makes verify fail.
    let o = cli(&st, &["restore-test", s(&bk)], "");
    assert!(!o.status.success(), "restore-test passed: {}", out(&o));
}

#[test]
fn member_key_refuses_a_key_file_flag() {
    let d = dir("member-flag");
    let st = d.join("state");
    let o = cli(
        &st,
        &[
            "--key-file",
            s(&d.join("nope.key")),
            "member-key",
            s(&d.join("m.key")),
        ],
        "",
    );
    assert_eq!(
        o.status.code(),
        Some(2),
        "--key-file was silently ignored: {}",
        out(&o)
    );
}

#[test]
fn publish_refuses_an_empty_folder_name() {
    let d = dir("publish-empty");
    let (db, st) = (d.join("db"), d.join("state"));
    assert!(
        cli(&st, &["put", s(&db), "Pooja"], &format!("{PW}\n{PW}\n"))
            .status
            .success()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(["publish", s(&db), ""])
        .env("VATHIDB_STATE_DIR", &st)
        .current_dir(&d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(
        !d.join("0.checkpoint").exists(),
        "publish with an empty folder wrote into the current folder: {}",
        out(&o)
    );
}

#[test]
fn adding_the_same_member_twice_is_one_member() {
    let d = dir("member-twice");
    let (db, st, mk) = (d.join("db"), d.join("state"), d.join("gosika.key"));
    assert!(
        cli(&st, &["put", s(&db), "Pooja"], &format!("{PW}\n{PW}\n"))
            .status
            .success()
    );
    let public = out(&cli(&st, &["member-key", s(&mk)], ""));
    let public = public.lines().last().unwrap().to_owned();
    cli(&st, &["add-member", s(&db), &public], &format!("{PW}\n"));
    let o = cli(&st, &["add-member", s(&db), &public], &format!("{PW}\n"));
    assert!(!out(&o).contains("2 member(s)"), "{}", out(&o));
}
