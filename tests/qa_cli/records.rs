//! `put`, `get` and `verify`.

use super::harness::*;

#[test]
fn put_get_verify_happy_path() {
    let env = Env::new("rec-happy");
    let db = env.path("db.json");
    let o = env.run(&["put", &db, "from Pooja"], &[PW]);
    assert_eq!((code(&o), out(&o)), (0, "stored record 0".to_string()));
    let o = env.run(&["get", &db, "0"], &[PW]);
    assert_eq!((code(&o), out(&o)), (0, "from Pooja".to_string()));
    let o = env.run(&["verify", &db], &[PW]);
    assert_eq!(code(&o), 0);
    assert_eq!(out(&o), "ok: 1 records, chain and signatures valid");
}

#[test]
fn put_keeps_text_byte_exact_when_piped() {
    let env = Env::new("rec-exact");
    let db = env.db("db.json");
    let text = "Pooja Gosika \u{e9}\u{1F600}\tline two";
    assert_eq!(code(&env.run(&["put", &db, text], &[PW])), 0);
    let o = env.run(&["get", &db, "1"], &[PW]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), format!("{text}\n"));
}

#[test]
fn record_commands_with_missing_arguments_are_usage_errors() {
    let env = Env::new("rec-missing");
    let db = env.path("db.json");
    for args in [
        vec!["put"],
        vec!["put", &db],
        vec!["get", &db],
        vec!["verify"],
    ] {
        assert_usage(&env.run_no_stdin(&args));
    }
    assert!(!env.exists("db.json"));
}

#[test]
fn bad_record_ids_are_usage_errors_before_the_password() {
    let env = Env::new("rec-bad-id");
    let db = env.db("db.json");
    let bad = [
        "abc",
        "-1",
        "1.5",
        "",
        " 1",
        "0x1",
        "1e3",
        "18446744073709551616",
    ];
    for id in bad {
        let o = env.run_no_stdin(&["get", &db, id]);
        assert_usage(&o);
        assert!(err(&o).contains("invalid record id"), "{id}: {}", err(&o));
    }
}

#[test]
fn record_ids_past_the_end_fail_without_panicking() {
    let env = Env::new("rec-range");
    let db = env.db("db.json");
    for id in ["1", "99", "18446744073709551615"] {
        assert_failed(&env.run(&["get", &db, id], &[PW]), "not found");
    }
}

#[test]
fn wrong_password_fails_every_record_command() {
    let env = Env::new("rec-wrong");
    let db = env.db("db.json");
    for args in [
        vec!["put", &db, "x"],
        vec!["get", &db, "0"],
        vec!["verify", &db],
    ] {
        let o = env.run(&args, &[WRONG_PW]);
        assert_failed(&o, "wrong password");
        assert_no_secret(&o, &[WRONG_PW, PW]);
    }
    assert_eq!(code(&env.run(&["verify", &db], &[PW])), 0);
}

#[test]
fn a_missing_database_is_created_only_by_put() {
    let env = Env::new("rec-create");
    let db = env.path("db.json");
    assert_failed(&env.run(&["get", &db, "0"], &[PW]), "");
    assert!(!env.exists("db.json"));
    assert_eq!(code(&env.run(&["put", &db, "from Pooja"], &[PW])), 0);
    assert!(env.exists("db.json"));
}

#[test]
fn read_commands_on_a_missing_database_say_so() {
    let env = Env::new("rec-no-db");
    let db = env.path("typo.json");
    assert_failed(&env.run(&["verify", &db], &[PW]), "no database");
    assert_failed(&env.run(&["get", &db, "0"], &[PW]), "no database");
    assert!(!env.exists("typo.json.lock"));
}

#[test]
fn a_weak_password_on_a_missing_database_reports_the_missing_file() {
    let env = Env::new("rec-no-db-weak");
    let db = env.path("typo.json");
    assert_failed(&env.run(&["verify", &db], &["pw"]), "no database");
}

#[test]
fn extra_record_arguments_are_usage_errors() {
    let env = Env::new("rec-extra");
    let db = env.db("db.json");
    assert_usage(&env.run(&["put", &db, "hello", "world"], &[PW]));
    assert_usage(&env.run(&["get", &db, "0", "1"], &[PW]));
    assert_usage(&env.run(&["verify", &db, "now"], &[PW]));
}

#[test]
fn verify_full_rebuilds_the_index_and_checks_the_checkpoint() {
    let env = Env::new("verify-full");
    let db = env.path("db.json");
    let o = env.run(&["insert", &db, "people", "pooja", "Pooja Gosika"], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run(&["verify", &db, "--full"], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        out(&o),
        "ok: 1 records, chain and signatures valid; index rebuilt from every record; no checkpoint"
    );
    let o = env.run(&["verify", &db, "--fast"], &[PW]);
    assert_eq!(code(&o), 2);
}

#[test]
fn publish_then_anyone_checks_the_log_without_the_password() {
    let env = Env::new("publish");
    let (db, log) = (env.path("db.json"), env.path("log"));
    assert_eq!(code(&env.run(&["put", &db, "from Pooja"], &[PW])), 0);
    let o = env.run(&["publish", &db, &log], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run(&["checkpoint", &db], &[PW]);
    // The signed note alone on stdout: its last line is a signature line.
    assert!(
        out(&o).lines().last().unwrap().starts_with('\u{2014}'),
        "{}",
        out(&o)
    );
    let vkey = err(&o)
        .lines()
        .find_map(|l| l.strip_prefix("verifier key: "))
        .unwrap()
        .to_owned();
    let o = env.run_no_stdin(&["check-log", &log, &vkey]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).starts_with("ok: 1 records"), "{}", out(&o));
    assert_usage(&env.run_no_stdin(&["publish", &db]));
}

#[test]
fn bytes_that_are_not_text_are_refused_not_changed() {
    let env = Env::new("binary-get");
    let db = env.db("people");
    let mut s = vathidb::Store::options().open(&db, PW.as_bytes()).unwrap();
    let me = s.owner_identity();
    s.put(&me, &[0xff, 0xfe, b'P', b'o', b'o', b'j', b'a'])
        .unwrap();
    drop(s);
    assert_failed(&env.run(&["get", &db, "1"], &[PW]), "not text");
}
