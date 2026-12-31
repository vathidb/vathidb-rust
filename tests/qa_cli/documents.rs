//! `insert`, `update`, `delete`, `doc`, `keys`, `history` and `collections`.

use super::harness::*;

#[test]
fn document_commands_happy_path() {
    let env = Env::new("doc-happy");
    let db = env.path("db.json");
    let o = env.run(&["insert", &db, "users", "pooja", "v1"], &[PW]);
    assert_eq!(
        (code(&o), out(&o)),
        (0, "inserted users/pooja as record 0".into())
    );
    let o = env.run(&["insert", &db, "users", "gosika", "g"], &[PW]);
    assert_eq!(out(&o), "inserted users/gosika as record 1");
    let o = env.run(&["update", &db, "users", "pooja", "v2"], &[PW]);
    assert_eq!(out(&o), "updated users/pooja as record 2");
    assert_eq!(out(&env.run(&["doc", &db, "users", "pooja"], &[PW])), "v2");
    assert_eq!(
        out(&env.run(&["keys", &db, "users"], &[PW])),
        "gosika\npooja"
    );
    assert_eq!(out(&env.run(&["collections", &db], &[PW])), "users");
    let o = env.run(&["delete", &db, "users", "gosika"], &[PW]);
    assert_eq!(out(&o), "deleted users/gosika as record 3");
    assert_eq!(
        out(&env.run(&["history", &db, "users", "pooja"], &[PW])),
        "0\n2"
    );
    assert_eq!(out(&env.run(&["keys", &db, "users"], &[PW])), "pooja");
}

#[test]
fn document_commands_with_missing_arguments_are_usage_errors() {
    let env = Env::new("doc-missing");
    let db = env.path("db.json");
    let cases: [&[&str]; 13] = [
        &["insert", &db],
        &["insert", &db, "users"],
        &["insert", &db, "users", "pooja"],
        &["update", &db, "users", "pooja"],
        &["update", &db],
        &["delete", &db, "users"],
        &["delete", &db],
        &["doc", &db, "users"],
        &["doc", &db],
        &["keys", &db],
        &["history", &db, "users"],
        &["history", &db],
        &["collections"],
    ];
    for args in cases {
        let o = env.run_no_stdin(args);
        assert_usage(&o);
        assert!(!err(&o).contains("Password"), "{args:?} prompted");
    }
    assert!(!env.exists("db.json"));
}

#[test]
fn bad_names_and_missing_documents_fail_cleanly() {
    let env = Env::new("doc-bad");
    let db = env.db("db.json");
    let long = "p".repeat(256);
    for (c, k) in [
        ("", "pooja"),
        ("users", ""),
        ("us\u{1}ers", "pooja"),
        (&long[..], "k"),
    ] {
        assert_failed(&env.run(&["insert", &db, c, k, "v"], &[PW]), "invalid name");
    }
    assert_eq!(
        code(&env.run(&["insert", &db, "users", "pooja", "v"], &[PW])),
        0
    );
    let dup = env.run(&["insert", &db, "users", "pooja", "v2"], &[PW]);
    assert_failed(&dup, "already exists");
    for args in [
        vec!["update", &db, "users", "nobody", "v"],
        vec!["delete", &db, "users", "nobody"],
        vec!["doc", &db, "users", "nobody"],
        vec!["doc", &db, "nowhere", "pooja"],
    ] {
        assert_failed(&env.run(&args, &[PW]), "not found");
    }
}

#[test]
fn unknown_collections_and_keys_list_nothing() {
    let env = Env::new("doc-empty");
    let db = env.db("db.json");
    let keys = env.run(&["keys", &db, "nowhere"], &[PW]);
    assert_eq!((code(&keys), out(&keys)), (0, String::new()));
    let hist = env.run(&["history", &db, "users", "nobody"], &[PW]);
    assert_eq!((code(&hist), out(&hist)), (0, String::new()));
    let cols = env.run(&["collections", &db], &[PW]);
    assert_eq!((code(&cols), out(&cols)), (0, String::new()));
}

#[test]
fn wrong_password_fails_every_document_command() {
    let env = Env::new("doc-wrong");
    let db = env.db("db.json");
    let cases: [&[&str]; 7] = [
        &["insert", &db, "users", "pooja", "v"],
        &["update", &db, "users", "pooja", "v"],
        &["delete", &db, "users", "pooja"],
        &["doc", &db, "users", "pooja"],
        &["keys", &db, "users"],
        &["history", &db, "users", "pooja"],
        &["collections", &db],
    ];
    for args in cases {
        let o = env.run(args, &[WRONG_PW]);
        assert_failed(&o, "wrong password");
        assert_no_secret(&o, &[WRONG_PW, PW]);
    }
}

#[test]
fn update_or_delete_on_a_missing_database_fails() {
    let env = Env::new("doc-no-db-write");
    let db = env.path("typo.json");
    assert_failed(&env.run(&["update", &db, "users", "pooja", "v"], &[PW]), "");
    assert_failed(&env.run(&["delete", &db, "users", "pooja"], &[PW]), "");
}

#[test]
fn update_or_delete_on_a_missing_database_create_nothing() {
    let env = Env::new("doc-no-db-create");
    let db = env.path("typo.json");
    env.run(&["update", &db, "users", "pooja", "v"], &[PW]);
    env.run(&["delete", &db, "users", "pooja"], &[PW]);
    assert!(!env.exists("typo.json"));
}

#[test]
fn read_document_commands_on_a_missing_database_say_so() {
    let env = Env::new("doc-no-db");
    let db = env.path("typo.json");
    let cases: [&[&str]; 4] = [
        &["doc", &db, "users", "pooja"],
        &["keys", &db, "users"],
        &["history", &db, "users", "pooja"],
        &["collections", &db],
    ];
    for args in cases {
        assert_failed(&env.run(args, &[PW]), "no database");
    }
}

#[test]
fn extra_document_arguments_are_usage_errors() {
    let env = Env::new("doc-extra");
    let db = env.db("db.json");
    let cases: [&[&str]; 4] = [
        &["insert", &db, "users", "pooja", "hello", "world"],
        &["doc", &db, "users", "pooja", "x"],
        &["keys", &db, "users", "x"],
        &["collections", &db, "x"],
    ];
    for args in cases {
        assert_usage(&env.run(args, &[PW]));
    }
}
