//! Every database is bound to the name `vathidb`.

mod common;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, two_records};

#[test]
fn a_new_database_is_bound_to_the_vathidb_name() {
    let path = two_records("labels-new");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "users", "pooja", b"{\"name\":\"Pooja Gosika\"}")
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"VATHILG2"));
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
