//! Two layers of encryption on records and key slots, and upgrading older files.

mod common;

use common::log::{edit_entries, nth_of, read_entries};
use common::{PASSWORD, tmp, two_records};
use vathidb::crypto::LAYERED_SIV as LAYERED;
use vathidb::store::FORMAT_VERSION;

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

/// `tests/fixtures/v5.log` was written by the last single-layer release (format version 5).
#[test]
fn version_5_files_open_and_new_writes_get_two_layers() {
    let path = tmp("layers-v5");
    std::fs::copy("tests/fixtures/v5.log", &path).unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v5");
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja").unwrap();

    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"made by format v5");
    assert_eq!(*s.get(1).unwrap(), b"from Pooja");
    let entries = read_entries(&path);
    assert_eq!(entries[0]["version"], FORMAT_VERSION);
    let records = of_type(&entries, "record");
    assert!(records[0].get("cipher").is_none());
    assert_eq!(records[1]["cipher"], LAYERED);
    // The password slot was rewrapped; the recovery slot waits until the recovery key is used.
    for slot in of_type(&entries, "key_slot") {
        let layered = slot["cipher"] == LAYERED;
        assert_eq!(layered, slot["kind"] == "password", "{slot}");
    }
}
