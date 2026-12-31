//! The witness key file: written whole, a file cut short is replaced, an emptied one reported.

mod common;

use std::fs;

use common::tmp;
use vathidb::witness::Book;

#[test]
fn an_unfinished_key_file_is_replaced_and_a_bad_one_refused() {
    let dir = tmp("witness-key-crash");
    let _ = fs::remove_dir_all(&dir);
    Book::new(&dir).unwrap();
    let key = dir.join("witness.key");
    let text = fs::read_to_string(&key).unwrap();
    assert_eq!(text.len(), 64);
    assert!(!dir.join("witness.key.tmp").exists());
    // The same key is read back on the next start.
    Book::new(&dir).unwrap();
    assert_eq!(fs::read_to_string(&key).unwrap(), text);
    // Cut to half its digits, as an older version's crash could leave it: replaced.
    fs::write(&key, &text[..32]).unwrap();
    assert!(Book::new(&dir).is_ok());
    assert_eq!(fs::read_to_string(&key).unwrap().len(), 64);
    // Emptied looks the same as damage to a key in use: reported, not replaced.
    fs::write(&key, "").unwrap();
    assert!(Book::new(&dir).is_err());
    // A finished file that is not a key is still refused, never silently replaced.
    fs::write(
        &key,
        "Pooja Gosika's notes, not a witness key at all, refuse this file",
    )
    .unwrap();
    assert!(Book::new(&dir).is_err());
}

#[test]
fn a_key_file_with_bytes_that_are_not_text_is_refused_not_replaced() {
    let dir = tmp("witness-key-bytes");
    let _ = fs::remove_dir_all(&dir);
    Book::new(&dir).unwrap();
    let key = dir.join("witness.key");
    let mut bytes = fs::read(&key).unwrap();
    bytes[10] = 0xff;
    fs::write(&key, &bytes).unwrap();
    assert!(Book::new(&dir).is_err());
    assert_eq!(fs::read(&key).unwrap(), bytes);
}
