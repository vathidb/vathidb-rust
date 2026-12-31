//! A checkpoint remembers the newest keyring mark, so open needs no search back for it, and an older keyring put back is still refused.

mod common;

use std::fs;

use common::{PASSWORD, open, tmp};

#[test]
fn a_keyring_put_back_after_a_checkpoint_is_still_refused() {
    let path = tmp("checkpoint-marks");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put_for("Pooja", &pooja, b"first").unwrap();
    let ring = s.keyring_path();
    let old = fs::read(&ring).unwrap();
    let id = s.put_for("Pooja Gosika", &pooja, b"second").unwrap();
    for i in 0..20 {
        s.insert(&pooja, "people", &format!("gosika{i}"), b"Gosika")
            .unwrap();
    }
    s.checkpoint().unwrap();
    drop(s);
    // Reopened from the checkpoint, the subject reads back.
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(&*s.get_for("Pooja Gosika", id).unwrap(), b"second");
    drop(s);
    // The keyring from before the newest mark is refused, though open started from the checkpoint.
    fs::write(&ring, old).unwrap();
    let s = open(&path, PASSWORD).unwrap();
    assert!(s.get_for("Pooja Gosika", id).is_err());
    assert!(s.get_for("Pooja", 0).is_err());
}
