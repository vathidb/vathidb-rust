//! Key keeper: recovery key, Argon2id strength and key file safety, without the password.

mod common;

use common::{PASSWORD, tmp, two_records};
use vathidb::workers::{KeyKeeper, Worker};
use vathidb::{KdfParams, KeyFile};

fn keeper(path: &std::path::Path) -> KeyKeeper {
    KeyKeeper::new(path).min_kdf(KdfParams::MINIMUM)
}

fn problem(k: &mut KeyKeeper) -> String {
    k.run().unwrap_err().to_string()
}

#[test]
fn a_missing_recovery_key_and_weak_settings_are_reported() {
    let path = two_records("kk-recovery");
    assert!(problem(&mut keeper(&path)).contains("no recovery key"));
    assert!(problem(&mut KeyKeeper::new(&path)).contains("below the minimum"));
    common::open(&path, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let mut k = keeper(&path);
    assert_eq!(k.run().unwrap(), "ok: 2 key slot(s), recovery key present");
}

#[test]
fn a_change_to_the_key_slots_is_noted() {
    let path = two_records("kk-change");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.add_recovery_key().unwrap();
    let mut k = keeper(&path);
    k.run().unwrap();
    s.change_password(b"Mossy-kettle-Draft-97-quill").unwrap();
    assert!(k.run().unwrap().ends_with("key slots changed"));
    assert!(!k.run().unwrap().ends_with("key slots changed"));
    // Someone who knows Pooja Gosika's password swaps in a recovery key only they hold.
    s.add_recovery_key().unwrap();
    assert!(k.run().unwrap().ends_with("key slots changed"));
    // A second password change keeps the slot order, and is still noticed.
    s.change_password(b"Pooja-Gosika-new-Lunar-77").unwrap();
    assert!(k.run().unwrap().ends_with("key slots changed"));
}

#[test]
fn key_file_problems_are_reported() {
    let path = two_records("kk-keyfile");
    let key = KeyFile::generate();
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.add_recovery_key().unwrap();
    s.use_key_file(PASSWORD, &key).unwrap();
    assert!(problem(&mut keeper(&path)).contains("none is being checked"));

    let missing = tmp("kk-missing").with_extension("key");
    assert!(problem(&mut keeper(&path).key_file(&missing)).contains("key file"));

    let beside = path.with_extension("key");
    key.save(&beside).unwrap();
    assert!(problem(&mut keeper(&path).key_file(&beside)).contains("next to the database"));
    let _ = std::fs::remove_file(&beside);
}
