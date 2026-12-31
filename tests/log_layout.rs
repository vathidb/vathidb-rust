//! A version 8 log must start with its own format name's magic and keep checked frame headers.

mod common;

use common::{PASSWORD, two_records};
use vathidb::Labels;
use vathidb::store::audit_file;

/// Write `bytes` to a copy of Pooja's database and say whether open or the audit accepts it.
fn accepted(name: &str, bytes: &[u8]) -> (bool, bool) {
    let path = common::tmp(name);
    std::fs::write(&path, bytes).unwrap();
    (
        common::open(&path, PASSWORD).is_ok(),
        audit_file(&path).is_ok(),
    )
}

#[test]
fn a_magic_naming_the_other_format_is_refused() {
    let bytes = std::fs::read(two_records("layout-magic")).unwrap();
    assert_eq!(accepted("layout-magic-same", &bytes), (true, true));
    let mut other = bytes.clone();
    other[..8].copy_from_slice(Labels::Legacy.checked_log_magic());
    assert_eq!(accepted("layout-magic-other", &other), (false, false));
}

#[test]
fn a_version_8_log_without_header_checksums_is_refused() {
    let bytes = std::fs::read(two_records("layout-plain")).unwrap();
    let mut plain = Labels::Current.log_magic().to_vec();
    let mut at = 8;
    while at < bytes.len() {
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        plain.extend(&bytes[at..at + 8]);
        plain.extend(&bytes[at + 12..at + 12 + len]);
        at += 12 + len;
    }
    assert_eq!(accepted("layout-plain-copy", &plain), (false, false));
}
