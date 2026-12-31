//! Rules for every command: exit codes, usage text, secrets and prompts.

use super::harness::*;

const ALL_COMMANDS: [&str; 22] = [
    "put",
    "get",
    "verify",
    "insert",
    "update",
    "delete",
    "doc",
    "keys",
    "history",
    "collections",
    "passwd",
    "recovery-key",
    "recover",
    "use-key-file",
    "drop-key-file",
    "enable-slh",
    "watch",
    "backup",
    "restore-test",
    "health",
    "key-check",
    "signer-check",
];

#[test]
fn usage_text_lists_every_command_and_exits_2() {
    let env = Env::new("gl-usage");
    let o = env.run_no_stdin(&[]);
    assert_usage(&o);
    for cmd in ALL_COMMANDS.iter().chain(&["--key-file"]) {
        assert!(err(&o).contains(cmd), "usage text lacks {cmd}");
    }
}

#[test]
fn unknown_or_incomplete_commands_are_usage_errors() {
    let env = Env::new("gl-unknown");
    let db = env.path("db.json");
    for args in [
        vec!["bogus", &db],
        vec!["PUT", &db, "x"],
        vec![&db],
        vec!["put"],
    ] {
        assert_usage(&env.run_no_stdin(&args));
    }
    assert!(!env.exists("db.json"));
}

#[test]
fn a_password_is_never_taken_from_the_command_line() {
    let env = Env::new("gl-pw-arg");
    let db = env.path("db.json");
    let cases: [&[&str]; 5] = [
        &["--password", PW, "put", &db, "x"],
        &["-p", PW, "put", &db, "x"],
        &["put", &db, "x", PW],
        &["put", &db, "x", "--password", PW],
        &["put", &db, &format!("--password={PW}")],
    ];
    for args in cases {
        let o = env.run_no_stdin(args);
        assert_ne!(code(&o), 0, "{args:?} ran without a piped password");
        assert!(!env.exists("db.json"), "{args:?} created a database");
    }
}

#[test]
fn secrets_are_never_echoed() {
    let env = Env::new("gl-echo");
    let db = env.db("db.json");
    let runs = [
        env.run(&["get", &db, "0"], &[PW]),
        env.run(&["get", &db, "0"], &[WRONG_PW]),
        env.run(&["put", &env.path("weak.json"), "x"], &["pooja-gosika"]),
        env.run(&["passwd", &db], &[PW, "pooja1"]),
        env.run(&["passwd", &db], &[WRONG_PW, NEW_PW]),
        env.run(&["verify", &db], &[&format!("{PW}\u{1b}[2J")]),
    ];
    for o in &runs {
        assert_no_secret(o, &[PW, WRONG_PW, NEW_PW, "pooja-gosika", "pooja1"]);
    }
}

#[test]
fn password_commands_read_the_password_from_stdin() {
    let env = Env::new("gl-needs-pw");
    let db = env.db("db.json");
    let cases: [&[&str]; 15] = [
        &["put", &db, "x"],
        &["get", &db, "0"],
        &["verify", &db],
        &["insert", &db, "c", "k", "v"],
        &["update", &db, "c", "k", "v"],
        &["delete", &db, "c", "k"],
        &["doc", &db, "c", "k"],
        &["keys", &db, "c"],
        &["history", &db, "c", "k"],
        &["collections", &db],
        &["passwd", &db],
        &["recovery-key", &db],
        &["use-key-file", &db, "k.key"],
        &["drop-key-file", &db],
        &["enable-slh", &db],
    ];
    for args in cases {
        assert_failed(&env.run_no_stdin(args), "could not read password");
    }
    assert_failed(
        &env.run_no_stdin(&["recover", &db]),
        "could not read recovery key",
    );
}

#[test]
fn worker_commands_never_ask_for_a_password() {
    let env = Env::new("gl-no-pw");
    let db = env.db("db.json");
    env.recovery_key(&db);
    let dir = env.path("backups");
    let cases: [&[&str]; 6] = [
        &["watch", &db, "--once"],
        &["backup", &db, &dir],
        &["restore-test", &dir],
        &["health", &db],
        &["key-check", &db],
        &["signer-check", &db],
    ];
    for args in cases {
        let o = env.run_no_stdin(args);
        assert_eq!(code(&o), 0, "{args:?}: {}", err(&o));
        assert!(
            !err(&o).to_lowercase().contains("password"),
            "{args:?} prompted"
        );
    }
}

#[test]
fn no_state_folder_is_a_failure_before_the_password() {
    let env = Env::new("gl-no-state");
    let db = env.path("db.json");
    let mut cmd = env.command(&["put", &db, "x"]);
    for var in [
        "VATHIDB_STATE_DIR",
        "XDG_STATE_HOME",
        "HOME",
        "LOCALAPPDATA",
    ] {
        cmd.env_remove(var);
    }
    let o = cmd.stdin(std::process::Stdio::null()).output().unwrap();
    assert_eq!(code(&o), FAILED, "{}", err(&o));
    assert!(err(&o).contains("VATHIDB_STATE_DIR"), "{}", err(&o));
    assert!(!env.exists("db.json"));
}

#[test]
fn a_directory_is_not_a_database() {
    let env = Env::new("gl-dir");
    let dir = env.dir.to_str().unwrap().to_string();
    assert_failed(&env.run(&["verify", &dir], &[PW]), "");
    assert_failed(&env.run(&["put", &dir, "x"], &[PW]), "");
    assert_failed(&env.run_no_stdin(&["watch", &dir, "--once"]), "");
}
