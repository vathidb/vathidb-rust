//! Members: another person opens the database with their own member key, no password.

use super::harness::*;

/// A database with a member, and the member's key file.
fn with_member(env: &Env) -> (String, String) {
    let db = env.db("people");
    let key = env.path("gosika.key");
    let o = env.run_no_stdin(&["member-key", &key]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let public = out(&o).lines().last().unwrap().to_owned();
    assert!(public.starts_with("vathidb-member-pub-"), "{public}");
    let o = env.run(&["add-member", &db, &public], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    (db, key)
}

#[test]
fn a_member_reads_with_their_key_and_no_password() {
    let env = Env::new("members");
    let (db, key) = with_member(&env);
    let o = env.run_no_stdin(&["--member-key", &key, "get", &db, "0"]);
    assert_eq!(out(&o).trim(), "from Pooja", "{}", err(&o));
    let o = env.run_no_stdin(&["--member-key", &key, "put", &db, "from Gosika"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
}

#[test]
fn only_the_owner_changes_who_can_open_it() {
    let env = Env::new("members-owner");
    let (db, key) = with_member(&env);
    for cmd in ["passwd", "remove-members", "drop-key-file"] {
        let o = env.run_no_stdin(&["--member-key", &key, cmd, &db]);
        assert_failed(&o, "needs the owner's password");
    }
    let o = env.run(&["remove-members", &db], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run_no_stdin(&["--member-key", &key, "get", &db, "0"]);
    assert_eq!(code(&o), FAILED, "{}", out(&o));
}

#[test]
fn a_member_key_file_is_never_overwritten_and_bad_keys_are_refused() {
    let env = Env::new("members-bad");
    let (db, key) = with_member(&env);
    assert_eq!(code(&env.run_no_stdin(&["member-key", &key])), FAILED);
    assert_failed(
        &env.run(&["add-member", &db, "vathidb-member-pub-00"], &[PW]),
        "not a member public key",
    );
    let o = env.run_no_stdin(&["--member-key", &db, "get", &db, "0"]);
    assert_failed(&o, "not a member key");
    let o = env.run_no_stdin(&["--member-key", &key, "get", &env.path("missing"), "0"]);
    assert_failed(&o, "no database");
}
