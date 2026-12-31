//! Point-in-time reads see the database exactly as it stood after an earlier record.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;

#[test]
fn an_earlier_view_shows_documents_as_they_were() {
    let path = tmp("snapshot-docs");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", b"Pooja").unwrap();
    s.insert(&pooja, "notes", "plan", b"draft").unwrap();
    let before = s.len() as u64;
    s.update(&pooja, "people", "pooja", b"Pooja Gosika")
        .unwrap();
    s.delete(&pooja, "notes", "plan").unwrap();
    s.insert(&pooja, "people", "gosika", b"Gosika").unwrap();

    let then = s.as_of(before).unwrap();
    assert_eq!(*then.get_doc("people", "pooja").unwrap(), b"Pooja");
    assert_eq!(*then.get_doc("notes", "plan").unwrap(), b"draft");
    assert_eq!(then.keys("people"), ["pooja"]);
    assert_eq!(then.collections(), ["notes", "people"]);
    assert_eq!(then.history("people", "pooja"), [0]);
    assert!(matches!(
        then.get_doc("people", "gosika"),
        Err(VathiDbError::DocumentNotFound { .. })
    ));

    let now = s.snapshot();
    assert_eq!(*now.get_doc("people", "pooja").unwrap(), b"Pooja Gosika");
    assert_eq!(now.keys("people"), ["gosika", "pooja"]);
    assert_eq!(now.collections(), ["people"]);
    assert!(now.get_doc("notes", "plan").is_err());
}

#[test]
fn a_view_hides_later_records_and_refuses_the_future() {
    let path = tmp("snapshot-records");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"first").unwrap();
    s.put(&pooja, b"second").unwrap();
    let one = s.as_of(1).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(*one.get(0).unwrap(), b"first");
    assert!(matches!(one.get(1), Err(VathiDbError::NotFound(1))));
    assert!(s.as_of(0).unwrap().is_empty());
    assert!(matches!(s.as_of(3), Err(VathiDbError::InvalidQuery(_))));
}

#[test]
fn a_view_reads_records_from_before_a_key_rotation() {
    let path = tmp("snapshot-rotation");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", b"before rotation")
        .unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.update(&pooja, "people", "pooja", b"after rotation")
        .unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(
        *s.as_of(1).unwrap().get_doc("people", "pooja").unwrap(),
        b"before rotation"
    );
    assert_eq!(
        *s.snapshot().get_doc("people", "pooja").unwrap(),
        b"after rotation"
    );
}
