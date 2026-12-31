//! accept-restore: a backup put back on purpose opens again, after the password.

use super::harness::*;

#[test]
fn a_restored_backup_is_refused_until_accepted() {
    let env = Env::new("accept-restore");
    let db = env.db("people");
    let backup = env.path("people.backup");
    std::fs::copy(&db, &backup).unwrap();
    assert_eq!(code(&env.run(&["put", &db, "from Gosika"], &[PW])), 0);
    std::fs::copy(&backup, &db).unwrap();
    assert_failed(&env.run(&["get", &db, "0"], &[PW]), "accept-restore");
    let o = env.run(&["accept-restore", &db], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("1 records"), "{}", out(&o));
    assert_eq!(
        out(&env.run(&["get", &db, "0"], &[PW])).trim(),
        "from Pooja"
    );
}

#[test]
fn repair_needs_no_password_and_leaves_a_sound_file_alone() {
    let env = Env::new("repair");
    let db = env.db("people");
    let o = env.run_no_stdin(&["repair", &db]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("no damage"), "{}", out(&o));
    assert_eq!(
        out(&env.run(&["get", &db, "0"], &[PW])).trim(),
        "from Pooja"
    );
}
