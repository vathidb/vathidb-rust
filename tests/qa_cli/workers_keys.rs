//! `key-check` and `signer-check`: no password, so stdin stays closed.

use super::harness::*;

#[test]
fn key_check_happy_path() {
    let env = Env::new("kc-happy");
    let db = env.db("db.json");
    assert_failed(&env.run_no_stdin(&["key-check", &db]), "no recovery key");
    env.recovery_key(&db);
    let o = env.run_no_stdin(&["key-check", &db]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    // The first run remembered one slot; the recovery key added a second.
    let added = "ok: 2 key slot(s), recovery key present, key slots changed";
    assert_eq!(out(&o), added);
    let o = env.run_no_stdin(&["key-check", &db]);
    assert_eq!(out(&o), "ok: 2 key slot(s), recovery key present");
    let o = env.run_no_stdin(&["key-check", &db, "--min-memory-kib", "0"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let huge = env.run_no_stdin(&["key-check", &db, "--min-memory-kib", "4000000000"]);
    assert_failed(&huge, "below the minimum");
}

#[test]
fn key_check_with_a_key_file() {
    let env = Env::new("kc-keyfile");
    let db = env.db("db.json");
    env.recovery_key(&db);
    std::fs::create_dir_all(env.dir.join("keys")).unwrap();
    let key = env.path("keys/db.key");
    assert_eq!(code(&env.run(&["use-key-file", &db, &key], &[PW])), 0);
    assert_failed(&env.run_no_stdin(&["key-check", &db]), "key file");
    let o = env.run_no_stdin(&["--key-file", &key, "key-check", &db]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let missing = env.path("keys/none.key");
    assert_failed(
        &env.run_no_stdin(&["--key-file", &missing, "key-check", &db]),
        "",
    );
}

#[test]
fn key_check_bad_arguments() {
    let env = Env::new("kc-args");
    let db = env.db("db.json");
    let cases: [&[&str]; 7] = [
        &["key-check"],
        &["key-check", &db, "--min-memory-kib"],
        &["key-check", &db, "--min-memory-kib", "abc"],
        &["key-check", &db, "--min-memory-kib", "-1"],
        &["key-check", &db, "--min-memory-kib", "99999999999"],
        &["key-check", &db, "--min-memory", "8"],
        &["key-check", &db, "extra"],
    ];
    for args in cases {
        assert_usage(&env.run_no_stdin(args));
    }
    assert_failed(
        &env.run_no_stdin(&["key-check", &env.path("typo.json")]),
        "",
    );
}

#[test]
fn worker_findings_are_not_called_io_errors() {
    let env = Env::new("kc-msg");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["key-check", &db]);
    assert_failed(&o, "no recovery key");
    assert!(!err(&o).contains("io error"), "{}", err(&o));
}

/// Pooja's public signing key for `db`, read with the library.
fn owner_key(db: &str) -> String {
    let store = vathidb::Store::options().open(db, PW.as_bytes()).unwrap();
    hex::encode(store.owner_identity().public_key())
}

#[test]
fn signer_check_happy_path_and_allow_list() {
    let env = Env::new("sc-happy");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["signer-check", &db]);
    assert_eq!((code(&o), out(&o)), (0, "ok: 1 signer(s)".into()));
    let allow = env.path("allow.txt");
    let list = format!("# Pooja Gosika\n{}  # owner\n\n", owner_key(&db));
    std::fs::write(&allow, list).unwrap();
    let o = env.run_no_stdin(&["signer-check", &db, "--allow", &allow]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    std::fs::write(&allow, "# nobody may write\n").unwrap();
    let o = env.run_no_stdin(&["signer-check", &db, "--allow", &allow]);
    assert_failed(&o, "not on the allow-list");
}

#[test]
fn signer_check_bad_allow_files() {
    let env = Env::new("sc-bad-allow");
    let db = env.db("db.json");
    let missing = env.path("none.txt");
    assert_failed(
        &env.run_no_stdin(&["signer-check", &db, "--allow", &missing]),
        "none.txt",
    );
    let bad = env.path("bad.txt");
    std::fs::write(&bad, "pooja\n").unwrap();
    assert_failed(
        &env.run_no_stdin(&["signer-check", &db, "--allow", &bad]),
        "not a key",
    );
    std::fs::write(&bad, format!("{}ab\n", "00".repeat(32))).unwrap();
    assert_failed(
        &env.run_no_stdin(&["signer-check", &db, "--allow", &bad]),
        "not a key",
    );
}

#[test]
fn signer_check_bad_arguments() {
    let env = Env::new("sc-args");
    let db = env.db("db.json");
    let cases: [&[&str]; 4] = [
        &["signer-check"],
        &["signer-check", &db, "--allow"],
        &["signer-check", &db, "--allowed", "x"],
        &["signer-check", &db, "extra"],
    ];
    for args in cases {
        assert_usage(&env.run_no_stdin(args));
    }
    assert_failed(
        &env.run_no_stdin(&["signer-check", &env.path("typo.json")]),
        "",
    );
}

#[test]
fn signer_check_and_key_check_report_what_changed_since_the_last_run() {
    let env = Env::new("sc-changes");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["signer-check", &db]);
    assert_eq!(out(&o), "ok: 1 signer(s)");
    let o = env.run(&["put", &db, "from Gosika"], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run_no_stdin(&["signer-check", &db]);
    assert!(out(&o).ends_with("+1 record(s)"), "{}", out(&o));
    env.recovery_key(&db);
    let o = env.run_no_stdin(&["key-check", &db]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run(&["passwd", &db], &[PW, NEW_PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run_no_stdin(&["key-check", &db]);
    assert!(out(&o).ends_with("key slots changed"), "{}", out(&o));
}
