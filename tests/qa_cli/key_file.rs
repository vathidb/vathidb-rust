//! `use-key-file`, `drop-key-file` and the global `--key-file` flag.

use super::harness::*;

/// A database that needs the key file `keys/db.key`; returns (db, key) paths.
fn keyed(env: &Env) -> (String, String) {
    let db = env.db("db.json");
    std::fs::create_dir_all(env.dir.join("keys")).unwrap();
    let key = env.path("keys/db.key");
    let o = env.run(&["use-key-file", &db, &key], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).starts_with("key file saved to"), "{}", out(&o));
    (db, key)
}

#[test]
fn use_key_file_and_key_file_flag_happy_path() {
    let env = Env::new("kf-happy");
    let (db, key) = keyed(&env);
    assert_failed(&env.run(&["get", &db, "0"], &[PW]), "key file");
    let o = env.run(&["--key-file", &key, "get", &db, "0"], &[PW]);
    assert_eq!((code(&o), out(&o)), (0, "from Pooja".into()));
    let o = env.run(&["--key-file", &key, "drop-key-file", &db], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(out(&env.run(&["get", &db, "0"], &[PW])), "from Pooja");
}

#[cfg(unix)]
#[test]
fn a_new_key_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new("kf-mode");
    let (_, key) = keyed(&env);
    let mode = std::fs::metadata(key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn use_key_file_never_overwrites_an_existing_file() {
    let env = Env::new("kf-exists");
    let db = env.db("db.json");
    let notes = env.path("notes.txt");
    std::fs::write(&notes, "Pooja's notes").unwrap();
    assert_failed(&env.run(&["use-key-file", &db, &notes], &[PW]), "exists");
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), "Pooja's notes");
    assert_eq!(out(&env.run(&["get", &db, "0"], &[PW])), "from Pooja");
}

#[test]
fn use_key_file_needs_a_path_and_the_password() {
    let env = Env::new("kf-args");
    let db = env.db("db.json");
    assert_usage(&env.run_no_stdin(&["use-key-file", &db]));
    let key = env.path("db.key");
    assert_failed(&env.run(&["use-key-file", &db, &key], &[WRONG_PW]), "wrong");
    assert_failed(&env.run(&["use-key-file", &db, ""], &[PW]), "");
}

#[test]
fn use_key_file_with_a_wrong_password_writes_no_key_file() {
    let env = Env::new("kf-wrong-leftover");
    let db = env.db("db.json");
    let key = env.path("db.key");
    env.run(&["use-key-file", &db, &key], &[WRONG_PW]);
    assert!(!env.exists("db.key"));
}

#[test]
fn a_keyed_database_refuses_bad_key_files() {
    let env = Env::new("kf-bad");
    let (db, _) = keyed(&env);
    let garbage = env.path("garbage.key");
    std::fs::write(&garbage, "not a key, Pooja").unwrap();
    let other = env.db("other.json");
    let foreign = env.path("keys/other.key");
    env.run(&["use-key-file", &other, &foreign], &[PW]);
    let missing = env.path("missing.key");
    for key in [&garbage, &foreign, &missing, &env.path("keys")] {
        assert_failed(&env.run(&["--key-file", key, "get", &db, "0"], &[PW]), "");
    }
}

#[test]
fn key_file_flag_needs_a_value_and_a_command() {
    let env = Env::new("kf-flag-args");
    let db = env.db("db.json");
    assert_usage(&env.run_no_stdin(&["--key-file"]));
    assert_usage(&env.run_no_stdin(&["--key-file", "k.key"]));
    assert_usage(&env.run_no_stdin(&["--key-file", "k.key", "get"]));
    assert_usage(&env.run_no_stdin(&["--key-file", "k.key", "get", &db]));
}

#[test]
fn keyed_access_commands_need_the_key_file() {
    let env = Env::new("kf-needed");
    let (db, key) = keyed(&env);
    let second = env.path("keys/second.key");
    assert_failed(&env.run(&["use-key-file", &db, &second], &[PW]), "key file");
    assert_failed(&env.run(&["drop-key-file", &db], &[PW]), "key file");
    let o = env.run(&["--key-file", &key, "passwd", &db], &[PW, NEW_PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_failed(&env.run(&["get", &db, "0"], &[NEW_PW]), "key file");
    let o = env.run(&["--key-file", &key, "get", &db, "0"], &[NEW_PW]);
    assert_eq!(out(&o), "from Pooja");
}

#[test]
fn recover_drops_a_lost_key_file() {
    let env = Env::new("kf-recover");
    let (db, key) = keyed(&env);
    let o = env.run(&["--key-file", &key, "recovery-key", &db], &[PW]);
    let rk = out(&o).lines().last().unwrap().to_string();
    std::fs::remove_file(&key).unwrap();
    assert_eq!(code(&env.run(&["recover", &db], &[&rk, NEW_PW])), 0);
    assert_eq!(out(&env.run(&["get", &db, "0"], &[NEW_PW])), "from Pooja");
}

#[test]
fn drop_key_file_on_a_password_only_database_does_not_break_it() {
    let env = Env::new("kf-drop-plain");
    let db = env.db("db.json");
    assert_ne!(code(&env.run(&["drop-key-file", &db], &[PW])), USAGE);
    assert_eq!(out(&env.run(&["get", &db, "0"], &[PW])), "from Pooja");
}

#[test]
fn a_missing_key_file_is_named_in_the_error() {
    let env = Env::new("kf-missing-msg");
    let (db, _) = keyed(&env);
    let o = env.run(&["--key-file", "nowhere.key", "get", &db, "0"], &[PW]);
    assert_failed(&o, "nowhere.key");
}

#[test]
fn key_file_flag_is_refused_where_it_has_no_effect() {
    let env = Env::new("kf-ignored");
    let db = env.db("db.json");
    let dir = env.path("backups");
    let cases: [&[&str]; 4] = [
        &["--key-file", "k.key", "watch", &db, "--once"],
        &["--key-file", "k.key", "health", &db],
        &["--key-file", "k.key", "backup", &db, &dir],
        &["--key-file", "k.key", "signer-check", &db],
    ];
    for args in cases {
        assert_usage(&env.run_no_stdin(args));
    }
}
