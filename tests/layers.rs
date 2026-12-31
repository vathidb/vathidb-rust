//! Two layers of encryption on records and key slots.

mod common;

use common::log::{edit_entries, nth_of, read_entries};
use common::{PASSWORD, two_records};
use vathidb::crypto::LAYERED_SIV as LAYERED;

fn of_type<'a>(entries: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    entries.iter().filter(|e| e["type"] == kind).collect()
}

#[test]
fn new_records_and_slots_use_two_layers() {
    let path = two_records("layers-new");
    let entries = read_entries(&path);
    assert!(
        of_type(&entries, "record")
            .iter()
            .all(|r| r["cipher"] == LAYERED)
    );
    assert!(
        of_type(&entries, "key_slot")
            .iter()
            .all(|s| s["cipher"] == LAYERED)
    );
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"second");
}

#[test]
fn removing_the_cipher_label_is_detected() {
    let path = two_records("layers-label");
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 0);
        e[i].as_object_mut().unwrap().remove("cipher");
    });
    assert!(common::open(&path, PASSWORD).is_err());
}
