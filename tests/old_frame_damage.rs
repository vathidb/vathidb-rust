//! Old (format 3 to 7) frames have no header checksum, so a damaged length used to look like a
//! cut-short last frame and drop every later record. A whole commit after it shows it is damage.

mod common;

use std::path::PathBuf;
use vathidb::VathiDbError;
use vathidb::store::audit_file;

const PW: &[u8] = b"fixture-pw";

fn copy(fixture: &str, name: &str) -> PathBuf {
    let path = common::tmp(&format!("old-frame-{name}"));
    std::fs::copy(format!("tests/fixtures/{fixture}"), &path).unwrap();
    path
}

fn pw(fixture: &str) -> &'static [u8] {
    match ["v5.log", "v6.log", "v7.log"].contains(&fixture) {
        true => common::PASSWORD,
        false => PW,
    }
}

/// Set one bit in the high byte of the length of the first record frame.
fn flip_first_record_length(path: &std::path::Path) {
    let mut b = std::fs::read(path).unwrap();
    let mut p = 8;
    while !b[p + 8..].starts_with(b"{\"type\":\"record\"") {
        p += 8 + u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize;
    }
    b[p + 3] ^= 0x40;
    std::fs::write(path, &b).unwrap();
}

#[test]
fn a_flipped_length_bit_in_an_old_log_is_damage_not_a_torn_write() {
    for fx in ["v4.log", "v5.log", "v6.log", "v7.log"] {
        let path = copy(fx, fx);
        let before = std::fs::read(&path).unwrap();
        flip_first_record_length(&path);
        let opened = common::open(&path, pw(fx)).map(|s| s.len());
        assert!(
            matches!(opened, Err(VathiDbError::Corrupt(_))),
            "{fx}: {opened:?}"
        );
        assert!(audit_file(&path).is_err(), "{fx}: the keyless audit passed");
        assert_ne!(
            std::fs::read(&path).unwrap(),
            before,
            "{fx}: the flip is in place"
        );
    }
}

#[test]
fn repair_keeps_a_copy_of_an_old_log_with_a_damaged_length() {
    let path = copy("v7.log", "repair");
    flip_first_record_length(&path);
    let damaged = std::fs::read(&path).unwrap();
    let kept = vathidb::store::repair(&path)
        .unwrap()
        .expect("damage found");
    assert_eq!(std::fs::read(kept.saved_as).unwrap(), damaged);
}

#[test]
fn an_old_log_cut_inside_its_last_frame_still_opens() {
    let path = copy("v7.log", "torn");
    let b = std::fs::read(&path).unwrap();
    std::fs::write(&path, &b[..b.len() - 5]).unwrap();
    let opened = common::open(&path, common::PASSWORD).map(|s| s.len());
    assert!(opened.is_ok(), "{opened:?}");
}
