//! A witness used for the first time does not hide a rollback this machine's anchor would catch.

use std::net::TcpListener;

use super::harness::*;

#[test]
fn a_new_witness_does_not_hide_a_rollback_the_local_anchor_catches() {
    let env = Env::new("witness-first-use");
    let db = env.db("db.json");
    let old = std::fs::read(&db).unwrap();
    assert_eq!(code(&env.run(&["put", &db, "second"], &[PW])), 0);
    std::fs::write(&db, old).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let book = vathidb::witness::Book::new(env.path("witness")).unwrap();
    std::thread::spawn(move || vathidb::witness::serve(listener, book));
    let mut child = env
        .command(&["get", &db, "0"])
        .env("VATHIDB_WITNESS", &address)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), FAILED, "{}", out(&o));
    assert!(err(&o).contains("rollback"), "{}", err(&o));
}
