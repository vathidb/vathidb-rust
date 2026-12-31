//! A rewrite keeps the database's group access, and a keyring read from memory still sees a
//! shred made by another program at once.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;

#[cfg(unix)]
#[test]
fn a_password_change_keeps_group_access_and_never_adds_others() {
    use std::os::unix::fs::PermissionsExt;
    let path = tmp("pooja-group-mode");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
    s.change_password(b"a new password for Pooja Gosika")
        .unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);
}

#[test]
fn a_shred_by_another_program_is_seen_through_the_cached_keyring() {
    let path = tmp("pooja-keyring-cache");
    let mut a = open(&path, PASSWORD).unwrap();
    let pooja = a.owner_identity();
    let id = a.put_for("pooja", &pooja, b"Pooja's address").unwrap();
    for _ in 0..3 {
        assert_eq!(&*a.get_for("pooja", id).unwrap(), b"Pooja's address");
    }
    assert!(a.has_subject("pooja").unwrap());
    let mut b = open(&path, PASSWORD).unwrap();
    assert!(b.shred("pooja").unwrap());
    let read = a.get_for("pooja", id);
    assert!(
        matches!(
            read,
            Err(VathiDbError::Shredded(_)) | Err(VathiDbError::Conflict)
        ),
        "{read:?}"
    );
}
