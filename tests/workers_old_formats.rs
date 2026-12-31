//! The background workers check format 1 and 2 files without the password, as open reads them.

mod common;

use std::fs;

use common::tmp;
use vathidb::workers::{Backup, Verifier, Worker};

#[test]
fn verifier_and_backup_clerk_accept_old_json_files_that_open() {
    for v in ["v1", "v2"] {
        let path = tmp(&format!("pooja-old-format-{v}"));
        fs::copy(format!("tests/fixtures/{v}.json"), &path).unwrap();
        common::open(&path, b"fixture-pw")
            .unwrap()
            .verify()
            .unwrap();
        let dir = tmp(&format!("pooja-old-format-{v}-backups"));
        let _ = fs::remove_dir_all(&dir);
        let verified = Verifier::new(&path).run();
        let saved = Backup::new(&path, &dir).run();
        assert!(
            verified.is_ok() && saved.is_ok(),
            "{v}: verifier {verified:?}, backup {saved:?}"
        );
    }
}

#[test]
fn a_changed_record_in_an_old_json_file_is_reported() {
    let path = tmp("pooja-old-format-tampered");
    let text = fs::read_to_string("tests/fixtures/v2.json").unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let ct = json["records"][0]["ciphertext"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = if ct.starts_with('0') { "1" } else { "0" };
    json["records"][0]["ciphertext"] = format!("{flipped}{}", &ct[1..]).into();
    fs::write(&path, json.to_string()).unwrap();
    assert!(Verifier::new(&path).run().is_err());
}

#[test]
fn the_key_keeper_reports_weak_password_settings_in_a_file_from_before_key_slots() {
    let path = tmp("pooja-old-format-keys");
    fs::copy("tests/fixtures/v2.json", &path).unwrap();
    let err = vathidb::workers::KeyKeeper::new(&path)
        .run()
        .unwrap_err()
        .to_string();
    assert!(err.contains("Argon2id settings below the minimum"), "{err}");
}
