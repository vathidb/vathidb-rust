//! `watch --once`, `backup`, `restore-test` and `health`: no password, so stdin stays closed.

use super::harness::*;

#[test]
fn watch_once_happy_path_and_tamper() {
    let env = Env::new("wk-watch");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["watch", &db, "--once"]);
    assert_eq!(
        (code(&o), out(&o)),
        (0, "ok: 1 records verified, 1 new".into())
    );
    std::fs::write(&db, b"VATHILOG not really").unwrap();
    assert_failed(&env.run_no_stdin(&["watch", &db, "--once"]), "");
}

#[test]
fn watch_bad_arguments() {
    let env = Env::new("wk-watch-args");
    let db = env.db("db.json");
    assert_usage(&env.run_no_stdin(&["watch"]));
    for bad in ["abc", "-5", "1.5", "--onc", "--ONCE", ""] {
        let o = env.run_no_stdin(&["watch", &db, bad]);
        assert_usage(&o);
        assert!(err(&o).contains("invalid interval"), "{bad}: {}", err(&o));
    }
}

#[test]
fn watch_on_a_missing_database_fails() {
    let env = Env::new("wk-watch-missing");
    assert_failed(
        &env.run_no_stdin(&["watch", &env.path("typo.json"), "--once"]),
        "",
    );
    assert!(!env.exists("typo.json"));
}

#[test]
fn workers_name_the_missing_database() {
    let env = Env::new("wk-missing-msg");
    let db = env.path("typo.json");
    let dir = env.path("backups");
    let cases: [&[&str]; 5] = [
        &["watch", &db, "--once"],
        &["health", &db],
        &["backup", &db, &dir],
        &["key-check", &db],
        &["signer-check", &db],
    ];
    for args in cases {
        assert_failed(&env.run_no_stdin(args), "typo.json");
    }
}

#[test]
fn watch_extra_arguments_are_usage_errors() {
    let env = Env::new("wk-watch-extra");
    let db = env.db("db.json");
    assert_usage(&env.run_no_stdin(&["watch", &db, "--once", "extra"]));
}

#[test]
fn backup_and_restore_test_happy_path() {
    let env = Env::new("wk-backup");
    let db = env.db("db.json");
    let dir = env.path("backups");
    let o = env.run_no_stdin(&["backup", &db, &dir]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).starts_with("saved "), "{}", out(&o));
    let again = env.run_no_stdin(&["backup", &db, &dir]);
    assert_eq!(code(&again), 0);
    let o = env.run_no_stdin(&["restore-test", &dir]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).starts_with("ok"), "{}", out(&o));
}

#[test]
fn backup_keep_prunes_old_copies() {
    let env = Env::new("wk-backup-keep");
    let db = env.db("db.json");
    let dir = env.path("backups");
    for n in 0..3 {
        env.run(&["put", &db, &format!("Pooja {n}")], &[PW]);
        let o = env.run_no_stdin(&["backup", &db, &dir, "--keep", "2"]);
        assert_eq!(code(&o), 0, "{}", err(&o));
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
}

#[test]
fn backup_bad_arguments() {
    let env = Env::new("wk-backup-args");
    let db = env.db("db.json");
    let dir = env.path("backups");
    let cases: [&[&str]; 8] = [
        &["backup", &db],
        &["backup", &db, &dir, "--keep"],
        &["backup", &db, &dir, "--keep", "abc"],
        &["backup", &db, &dir, "--keep", "-1"],
        &["backup", &db, &dir, "--keep", "1.5"],
        &["backup", &db, &dir, "--kept", "2"],
        &["backup", &db, &dir, "--keep", "2", "extra"],
        &["backup", &db, &dir, "extra"],
    ];
    for args in cases {
        assert_usage(&env.run_no_stdin(args));
    }
    assert!(!env.exists("backups"));
    assert_failed(
        &env.run_no_stdin(&["backup", &env.path("typo.json"), &dir]),
        "",
    );
}

#[test]
fn backup_keep_zero_is_a_usage_error() {
    let env = Env::new("wk-backup-keep0");
    let db = env.db("db.json");
    assert_usage(&env.run_no_stdin(&["backup", &db, &env.path("b"), "--keep", "0"]));
}

#[test]
fn backup_to_an_empty_folder_name_is_refused() {
    let env = Env::new("wk-backup-empty");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["backup", &db, ""]);
    assert_ne!(code(&o), 0, "{}", out(&o));
}

#[test]
fn restore_test_bad_arguments() {
    let env = Env::new("wk-restore-args");
    assert_usage(&env.run_no_stdin(&["restore-test"]));
    assert_failed(
        &env.run_no_stdin(&["restore-test", &env.path("none")]),
        "no backups",
    );
}

#[test]
fn restore_test_extra_argument_gets_a_clear_message() {
    let env = Env::new("wk-restore-extra");
    let o = env.run_no_stdin(&["restore-test", &env.path("b"), "extra"]);
    assert_usage(&o);
    assert!(!err(&o).contains("unknown command"), "{}", err(&o));
}

#[test]
fn health_happy_path_and_limits() {
    let env = Env::new("wk-health");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["health", &db]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).starts_with("ok: "), "{}", out(&o));
    let big = env.run_no_stdin(&["health", &db, "--max-bytes", "100000000"]);
    assert_eq!(code(&big), 0);
    assert_failed(
        &env.run_no_stdin(&["health", &db, "--max-bytes", "0"]),
        "limit",
    );
    let dir = env.path("backups");
    assert_failed(
        &env.run_no_stdin(&["health", &db, "--backups", &dir]),
        "backups",
    );
    env.run_no_stdin(&["backup", &db, &dir]);
    assert_eq!(
        code(&env.run_no_stdin(&["health", &db, "--backups", &dir])),
        0
    );
    assert_failed(&env.run_no_stdin(&["health", &env.path("typo.json")]), "");
}

#[test]
fn health_bad_arguments() {
    let env = Env::new("wk-health-args");
    let db = env.db("db.json");
    let cases: [&[&str]; 7] = [
        &["health"],
        &["health", &db, "--max-bytes"],
        &["health", &db, "--max-bytes", "abc"],
        &["health", &db, "--max-bytes", "-3"],
        &["health", &db, "--backups"],
        &["health", &db, "--max-byte", "3"],
        &["health", &db, "extra"],
    ];
    for args in cases {
        assert_usage(&env.run_no_stdin(args));
    }
}
