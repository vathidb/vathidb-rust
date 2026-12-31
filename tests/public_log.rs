//! The public transparency log: anyone can check the history with the verifier key alone.

mod common;

use std::fs;

use common::{PASSWORD, open, tmp};
use vathidb::witness::public_log::{self, check, entry};

#[test]
fn a_published_history_checks_out_without_the_password() {
    let (path, dir) = (tmp("plog-ok"), tmp("plog-ok").with_extension("log"));
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for i in 0..3 {
        s.put(&pooja, format!("Pooja {i}").as_bytes()).unwrap();
        s.publish(&dir).unwrap();
    }
    s.publish(&dir).unwrap();
    assert_eq!(
        public_log::len(&dir).unwrap(),
        3,
        "no entry without new records"
    );
    let vkey = s.checkpoint_vkey();
    drop(s);
    let head = check(&dir, &[&vkey]).unwrap();
    assert_eq!(head.count, 3);
}

#[test]
fn a_rewritten_history_is_caught() {
    let (path, dir) = (tmp("plog-fork"), tmp("plog-fork").with_extension("log"));
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.publish(&dir).unwrap();
    s.put(&pooja, b"Pooja again").unwrap();
    s.publish(&dir).unwrap();
    let vkey = s.checkpoint_vkey();

    // A proof from a different history, or a dropped proof, fails.
    fs::write(
        entry(&dir, 1, "proof"),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
    )
    .unwrap();
    assert!(check(&dir, &[&vkey]).is_err());
    fs::remove_file(entry(&dir, 1, "proof")).unwrap();
    assert!(check(&dir, &[&vkey]).is_err());
}

#[test]
fn a_checkpoint_from_another_key_is_refused() {
    let (a, dir) = (tmp("plog-a"), tmp("plog-a").with_extension("log"));
    let mut s = open(&a, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    s.publish(&dir).unwrap();
    let other = open(tmp("plog-b"), PASSWORD).unwrap();
    assert!(check(&dir, &[&other.checkpoint_vkey()]).is_err());
}

#[test]
fn a_log_survives_a_key_rotation_and_then_refuses_the_old_key() {
    let (path, dir) = (tmp("plog-rot"), tmp("plog-rot").with_extension("log"));
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.publish(&dir).unwrap();
    let old = s.checkpoint_vkey();
    s.rotate_keys(PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja again").unwrap();
    s.publish(&dir).unwrap();
    let new = s.checkpoint_vkey();
    assert_eq!(check(&dir, &[&old, &new]).unwrap().count, 2);
    assert!(check(&dir, &[&old]).is_err(), "the new key was not given");
    assert!(
        check(&dir, &[&new, &old]).is_err(),
        "keys in the wrong order"
    );
}

#[test]
fn another_databases_log_is_never_extended() {
    let dir = tmp("plog-mix").with_extension("log");
    let mut a = open(tmp("plog-mix-a"), PASSWORD).unwrap();
    let mut b = open(tmp("plog-mix-b"), PASSWORD).unwrap();
    for s in [&mut a, &mut b] {
        let pooja = s.owner_identity();
        s.put(&pooja, b"Pooja Gosika").unwrap();
    }
    a.publish(&dir).unwrap();
    assert!(b.publish(&dir).is_err());
    assert_eq!(public_log::len(&dir).unwrap(), 1);
}
