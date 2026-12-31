//! A password is judged on its exact bytes, so a stray invalid byte can't hide a common one.

mod common;

use vathidb::VathiDbError;

#[test]
fn a_common_password_with_one_invalid_byte_is_refused_on_create() {
    let path = common::tmp("password-bytes-pooja");
    let _ = std::fs::remove_file(&path);
    let created = common::open(&path, b"pass\xffword1234");
    assert!(matches!(created, Err(VathiDbError::WeakPassword)));
    let _ = std::fs::remove_file(&path);
}
