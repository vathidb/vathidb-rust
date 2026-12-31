//! `passwd`, `recovery-key`, `recover` and `enable-slh`.

use super::harness::*;

#[test]
fn passwd_happy_path() {
    let env = Env::new("acc-passwd");
    let db = env.db("db.json");
    let o = env.run(&["passwd", &db], &[PW, NEW_PW]);
    assert_eq!((code(&o), out(&o)), (0, "password changed".into()));
    assert_no_secret(&o, &[PW, NEW_PW]);
    assert_failed(&env.run(&["get", &db, "0"], &[PW]), "wrong password");
    assert_eq!(out(&env.run(&["get", &db, "0"], &[NEW_PW])), "from Pooja");
}

#[test]
fn passwd_failures_keep_the_old_password() {
    let env = Env::new("acc-passwd-bad");
    let db = env.db("db.json");
    let wrong = env.run(&["passwd", &db], &[WRONG_PW, NEW_PW]);
    assert_failed(&wrong, "wrong password");
    assert_no_secret(&wrong, &[WRONG_PW, NEW_PW]);
    let weak = env.run(&["passwd", &db], &[PW, "pooja"]);
    assert_failed(&weak, "too weak");
    assert_no_secret(&weak, &[PW]);
    assert_failed(
        &env.run(&["passwd", &db], &[PW]),
        "could not read new password",
    );
    assert_failed(&env.run(&["passwd", &db], &[PW, ""]), "must not be empty");
    assert_eq!(out(&env.run(&["get", &db, "0"], &[PW])), "from Pooja");
}

#[test]
fn a_new_password_given_as_an_argument_is_never_used() {
    let env = Env::new("acc-passwd-arg");
    let db = env.db("db.json");
    let o = env.run_no_stdin(&["passwd", &db, NEW_PW]);
    assert_ne!(code(&o), 0);
    assert_no_secret(&o, &[NEW_PW]);
    assert_failed(&env.run(&["get", &db, "0"], &[NEW_PW]), "wrong password");
    assert_eq!(out(&env.run(&["get", &db, "0"], &[PW])), "from Pooja");
}

#[test]
fn passwd_refuses_a_password_argument() {
    let env = Env::new("acc-passwd-arg-usage");
    let db = env.db("db.json");
    let o = env.run(&["passwd", &db, NEW_PW], &[PW, PW]);
    assert_usage(&o);
    assert_no_secret(&o, &[NEW_PW]);
}

#[test]
fn access_commands_need_an_existing_database() {
    let env = Env::new("acc-no-db");
    let db = env.path("typo.json");
    let cases: [&[&str]; 6] = [
        &["passwd", &db],
        &["recovery-key", &db],
        &["recover", &db],
        &["use-key-file", &db, "k.key"],
        &["drop-key-file", &db],
        &["enable-slh", &db],
    ];
    for args in cases {
        let o = env.run_no_stdin(args);
        assert_failed(&o, "no database at");
        assert!(!env.exists("typo.json") && !env.exists("k.key"), "{args:?}");
    }
}

#[test]
fn recovery_key_and_recover_happy_path() {
    let env = Env::new("acc-recover");
    let db = env.db("db.json");
    let key = env.recovery_key(&db);
    assert_eq!(key.split('-').count(), 16, "{key}");
    let o = env.run(&["recover", &db], &[&key, NEW_PW]);
    assert_eq!((code(&o), out(&o)), (0, "password changed".into()));
    assert_no_secret(&o, &[&key, NEW_PW]);
    assert_eq!(out(&env.run(&["get", &db, "0"], &[NEW_PW])), "from Pooja");
    assert_failed(&env.run(&["get", &db, "0"], &[PW]), "wrong password");
}

#[test]
fn a_new_recovery_key_replaces_the_old_one() {
    let env = Env::new("acc-recover-replace");
    let db = env.db("db.json");
    let old = env.recovery_key(&db);
    let new = env.recovery_key(&db);
    assert_ne!(old, new);
    assert_failed(&env.run(&["recover", &db], &[&old, NEW_PW]), "");
    assert_eq!(code(&env.run(&["recover", &db], &[&new, NEW_PW])), 0);
}

#[test]
fn recover_rejects_bad_keys_without_echoing_them() {
    let env = Env::new("acc-recover-bad");
    let db = env.db("db.json");
    let other = env.db("other.json");
    let foreign = env.recovery_key(&other);
    let malformed = "pooja-gosika-not-a-key";
    for key in [malformed, &foreign[..], PW] {
        let o = env.run(&["recover", &db], &[key, NEW_PW]);
        assert_failed(&o, "");
        assert_no_secret(&o, &[key, NEW_PW]);
    }
    assert_failed(
        &env.run(&["recover", &db], &[]),
        "could not read recovery key",
    );
    assert_eq!(out(&env.run(&["get", &db, "0"], &[PW])), "from Pooja");
}

#[test]
fn bad_recovery_key_errors_do_not_mention_index_keys() {
    let env = Env::new("acc-recover-msg");
    let db = env.db("db.json");
    let o = env.run(&["recover", &db], &["pooja-gosika-not-a-key", NEW_PW]);
    assert_failed(&o, "recovery key");
    assert!(!err(&o).contains("index key"), "{}", err(&o));
}

#[test]
fn recovery_key_and_enable_slh_need_the_password() {
    let env = Env::new("acc-wrong");
    let db = env.db("db.json");
    for cmd in ["recovery-key", "enable-slh", "drop-key-file"] {
        let o = env.run(&[cmd, &db], &[WRONG_PW]);
        assert_failed(&o, "wrong password");
        assert_no_secret(&o, &[WRONG_PW]);
    }
}

#[test]
fn enable_slh_happy_path_and_repeat() {
    let env = Env::new("acc-slh");
    let db = env.db("db.json");
    let o = env.run(&["enable-slh", &db], &[PW]);
    assert_eq!(code(&o), 0);
    assert!(out(&o).starts_with("SLH-DSA on"), "{}", out(&o));
    assert_eq!(code(&env.run(&["put", &db, "signed by Pooja"], &[PW])), 0);
    assert!(out(&env.run(&["verify", &db], &[PW])).starts_with("ok: 2 records"));
    assert_ne!(code(&env.run(&["enable-slh", &db], &[PW])), USAGE);
}

#[test]
fn extra_access_arguments_are_usage_errors() {
    let env = Env::new("acc-extra");
    let db = env.db("db.json");
    for cmd in ["recovery-key", "recover", "drop-key-file", "enable-slh"] {
        assert_usage(&env.run_no_stdin(&[cmd, &db, "extra"]));
    }
}

#[test]
fn recover_without_a_recovery_key_says_there_is_none() {
    let env = Env::new("acc-recover-none");
    let db = env.db("db.json");
    let key = "0123-4567-89ab-cdef-0123-4567-89ab-cdef-0123-4567-89ab-cdef-0123-4567-89ab-cdef";
    let o = env.run(&["recover", &db], &[key, NEW_PW]);
    assert_failed(&o, "no recovery key");
    assert!(!err(&o).contains("tampered"), "{}", err(&o));
    assert_no_secret(&o, &[key, NEW_PW]);
}
