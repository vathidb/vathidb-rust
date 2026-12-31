//! Key files: unlocking needs the password and the key file together.

mod common;

use std::path::Path;

use common::{PASSWORD, tmp, two_records};
use vathidb::store::SlotKind;
use vathidb::{KdfParams, KeyFile, RecoveryKey, Store, VathiDbError};

const NEW_PASSWORD: &[u8] = b"Mossy-kettle-Draft-97-quill";

fn open_with(path: &Path, password: &[u8], key: &KeyFile) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .open_with_key_file(path, password, key)
}

/// A store with two records that now needs `key` to open.
fn with_key_file(name: &str, key: &KeyFile) -> std::path::PathBuf {
    let path = two_records(name);
    common::open(&path, PASSWORD)
        .unwrap()
        .use_key_file(PASSWORD, key)
        .unwrap();
    path
}

#[test]
fn the_password_alone_no_longer_opens_it() {
    let key = KeyFile::generate();
    let path = with_key_file("kf-required", &key);
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::KeyFileRequired)
    ));
    let s = open_with(&path, PASSWORD, &key).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"second");
    assert!(s.uses_key_file());
    assert_eq!(s.key_slots(), vec![SlotKind::PasswordAndKeyFile]);
}

#[test]
fn a_wrong_key_file_or_password_is_rejected() {
    let key = KeyFile::generate();
    let path = with_key_file("kf-wrong", &key);
    let other = KeyFile::generate();
    assert!(matches!(
        open_with(&path, PASSWORD, &other),
        Err(VathiDbError::Authentication)
    ));
    assert!(matches!(
        open_with(&path, NEW_PASSWORD, &key),
        Err(VathiDbError::Authentication)
    ));
}

#[test]
fn a_new_database_can_need_a_key_file_from_the_start() {
    let path = tmp("kf-new");
    let key = KeyFile::generate();
    let mut s = open_with(&path, PASSWORD, &key).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja").unwrap();
    assert!(common::open(&path, PASSWORD).is_err());
    let s = open_with(&path, PASSWORD, &key).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"from Pooja");
}

#[test]
fn a_password_only_change_is_refused_while_a_key_file_is_in_use() {
    let key = KeyFile::generate();
    let path = with_key_file("kf-passwd", &key);
    let mut s = open_with(&path, PASSWORD, &key).unwrap();
    assert!(matches!(
        s.change_password(NEW_PASSWORD),
        Err(VathiDbError::KeyFileInUse)
    ));
    // The password changes together with the key file instead.
    s.use_key_file(NEW_PASSWORD, &key).unwrap();
    assert!(open_with(&path, PASSWORD, &key).is_err());
    assert!(open_with(&path, NEW_PASSWORD, &key).is_ok());
}

#[test]
fn a_lost_key_file_is_recovered_with_the_recovery_key() {
    let key = KeyFile::generate();
    let path = with_key_file("kf-recover", &key);
    let recovery = open_with(&path, PASSWORD, &key)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let recovery = RecoveryKey::parse(&recovery.to_text()).unwrap();
    let mut s = Store::options()
        .open_with_recovery_key(&path, &recovery)
        .unwrap();
    s.stop_using_key_file(NEW_PASSWORD).unwrap();
    let s = common::open(&path, NEW_PASSWORD).unwrap();
    assert!(!s.uses_key_file());
    assert_eq!(*s.get(0).unwrap(), b"first");
}

#[test]
fn a_key_file_is_saved_privately_and_never_overwritten() {
    let path = tmp("kf-save").with_extension("key");
    let key = KeyFile::generate();
    key.save(&path).unwrap();
    assert!(KeyFile::generate().save(&path).is_err());
    let loaded = KeyFile::load(&path).unwrap();
    assert_eq!(loaded.to_text().as_str(), key.to_text().as_str());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let _ = std::fs::remove_file(&path);
}
