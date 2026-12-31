//! Closed pipes, unusable state folders and files that are not databases.

use std::io::Write;

use super::harness::*;

#[test]
fn a_closed_stdout_is_not_a_panic() {
    let env = Env::new("closed-stdout");
    let db = env.db("a.db");
    let mut child = env
        .command(&["get", &db, "0"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The reader goes away before the CLI has finished its slow key derivation.
    drop(child.stdout.take());
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    let o = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
    assert_ne!(o.status.code(), Some(101), "panicked: {stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
}

#[test]
fn a_recovery_key_nobody_saw_is_a_failure() {
    let env = Env::new("unseen-recovery-key");
    let db = env.db("a.db");
    let mut child = env
        .command(&["recovery-key", &db])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    let o = child.wait_with_output().unwrap();
    assert_failed(&o, "run recovery-key again");
}

#[test]
fn an_empty_state_folder_setting_is_treated_as_unset() {
    let env = Env::new("empty-state");
    let home = env.path("home");
    std::fs::create_dir_all(&home).unwrap();
    let db = env.path("a.db");
    let mut child = env
        .command(&["put", &db, "from Pooja"])
        .env("VATHIDB_STATE_DIR", "")
        .env("XDG_STATE_HOME", &home)
        .env("LOCALAPPDATA", &home)
        .env("HOME", &home)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        !env.exists("anchors"),
        "anchors were written next to the database, in the current folder"
    );
}

#[test]
fn a_failed_command_does_not_leave_a_new_database() {
    let env = Env::new("bad-state");
    let state_file = env.path("state-is-a-file");
    std::fs::write(&state_file, "x").unwrap();
    let db = env.path("new.db");
    let mut child = env
        .command(&["put", &db, "from Pooja"])
        .env("VATHIDB_STATE_DIR", &state_file)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    let o = child.wait_with_output().unwrap();
    if code(&o) != 0 {
        assert!(
            !env.exists("new.db"),
            "exit {} but {db} holds the record",
            code(&o)
        );
    }
}

#[test]
fn a_file_that_is_not_a_database_is_named_as_such() {
    let env = Env::new("not-a-database");
    std::fs::write(env.path("text.db"), "hello from Pooja\n").unwrap();
    std::fs::write(env.path("empty.db"), "").unwrap();
    for name in ["text.db", "empty.db"] {
        let db = env.path(name);
        for args in [vec!["verify", &db], vec!["watch", &db, "--once"]] {
            let o = env.run(&args, &[PW]);
            assert_eq!(code(&o), FAILED, "{args:?}: {}", err(&o));
            assert!(
                !err(&o).contains("serialization error"),
                "{name}: {}",
                err(&o)
            );
        }
    }
}
