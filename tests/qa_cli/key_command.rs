//! `--key-command`: a program holds the second secret.

use std::os::unix::fs::PermissionsExt;

use super::harness::*;

/// Write a program that answers a challenge with `body`; `$c` is the challenge.
fn program(env: &Env, name: &str, body: &str) -> String {
    let path = env.path(name);
    std::fs::write(&path, format!("#!/bin/sh\nread c\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

const KEYED: &str = "printf 'held by Pooja %s' \"$c\" | sha256sum | cut -d' ' -f1";

#[test]
fn a_database_can_need_a_key_held_by_a_program() {
    let env = Env::new("key-command");
    let db = env.db("people");
    let device = program(&env, "device", KEYED);
    env.recovery_key(&db);
    let o = env.run(&["use-key-command", &db, &device], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(code(&env.run(&["get", &db, "0"], &[PW])), 1);
    let o = env.run(&["--key-command", &device, "get", &db, "0"], &[PW]);
    assert_eq!(out(&o).trim(), "from Pooja", "{}", err(&o));
    // A new password keeps the key, and dropping it goes back to the password alone.
    let o = env.run(&["--key-command", &device, "passwd", &db], &[PW, NEW_PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let new = [NEW_PW];
    let o = env.run(&["--key-command", &device, "drop-key-file", &db], &new);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(code(&env.run(&["get", &db, "0"], &new)), 0);
}

#[test]
fn a_program_that_protects_nothing_is_refused_and_changes_nothing() {
    let env = Env::new("key-command-bad");
    let db = env.db("people");
    env.recovery_key(&db);
    let bad = [
        ("echo", "echo \"$c\"", "the challenge itself"),
        ("short", "echo abcd", "fewer than 32 bytes"),
        ("words", "echo not hex", "did not answer in hex"),
        ("fails", "exit 3", "failed"),
        (
            "changes",
            "head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n'",
            "a different answer the second time",
        ),
        ("long", "printf '%05000d' 7", "more than 4096 bytes"),
        (
            "raw",
            "head -c 40 /dev/zero | tr '\\0' '\\377'",
            "did not answer in hex",
        ),
    ];
    for (name, body, why) in bad {
        let p = program(&env, name, body);
        let o = env.run(&["use-key-command", &db, &p], &[PW]);
        assert_eq!(code(&o), 1, "{name}");
        assert!(err(&o).contains(why), "{name}: {}", err(&o));
    }
    let o = env.run(&["use-key-command", &db, &env.path("missing")], &[PW]);
    assert_eq!(code(&o), 1);
    assert_eq!(code(&env.run(&["get", &db, "0"], &[PW])), 0);
}

#[test]
fn a_new_database_is_not_created_with_a_key_command() {
    let env = Env::new("key-command-new");
    let device = program(&env, "device", KEYED);
    let db = env.path("people");
    let o = env.run(&["--key-command", &device, "put", &db, "Pooja"], &[PW]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("create it first"), "{}", err(&o));
    assert!(!env.exists("people"));
}

#[test]
fn a_key_command_needs_a_recovery_key_first() {
    let env = Env::new("key-command-no-recovery");
    let db = env.db("people");
    let device = program(&env, "device", KEYED);
    let o = env.run(&["use-key-command", &db, &device], &[PW]);
    assert_failed(&o, "make a recovery key first");
    assert_eq!(code(&env.run(&["get", &db, "0"], &[PW])), 0);
}
