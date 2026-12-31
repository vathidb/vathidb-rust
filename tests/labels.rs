//! New databases are bound to the name `vathidb`; older `toshi` files keep working.

mod common;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, tmp, two_records};

#[test]
fn a_new_database_has_no_trace_of_the_old_name() {
    let path = two_records("labels-new");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "users", "pooja", b"{\"name\":\"Pooja Gosika\"}")
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"VATHILG2"));
    assert!(
        !String::from_utf8_lossy(&bytes)
            .to_lowercase()
            .contains("toshi")
    );
    let entries = read_entries(&path);
    assert_eq!(entries[0]["labels"], "vathidb");
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(
        *s.get_doc("users", "pooja").unwrap(),
        b"{\"name\":\"Pooja Gosika\"}"
    );
}

#[test]
fn changing_the_stored_name_is_detected() {
    let path = two_records("labels-swap");
    edit_entries(&path, |e| {
        e[0].as_object_mut().unwrap().remove("labels");
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn an_older_file_keeps_its_name_after_writes() {
    let path = tmp("labels-legacy");
    std::fs::copy("tests/fixtures/v6.log", &path).unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja").unwrap();
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"from Pooja");
    // The v6 file is rewritten on its first write, with checked frame headers.
    assert!(std::fs::read(&path).unwrap().starts_with(b"TOSHILG2"));
    assert!(read_entries(&path)[0].get("labels").is_none());
}
