//! The FIPS profile: PBKDF2 for passwords and AES-256-GCM for both layers, through every write, key change and checker.

mod common;

use std::process::Command;

use common::log::read_entries;
use common::{PASSWORD, tmp};
use vathidb::crypto::{KdfParams, LAYERED_FIPS};
use vathidb::store::{Store, audit_file};

#[test]
fn a_fips_database_uses_only_its_profile_and_passes_every_checker() {
    let path = tmp("fips-profile");
    let mut s = Store::options().fips().open(&path, PASSWORD).unwrap();
    assert!(s.is_fips());
    assert_eq!(s.kdf().label(), "pbkdf2-sha256:i=600000");
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.insert(&pooja, "people", "pooja", br#"{"name":"Pooja"}"#)
        .unwrap();
    let id = s.put_for("Pooja Gosika", &pooja, b"Gosika").unwrap();
    let recovery = s.add_recovery_key().unwrap();
    s.checkpoint().unwrap();
    drop(s);
    let mut s = Store::options()
        .open_with_recovery_key(&path, &recovery)
        .unwrap();
    s.change_password(b"Pooja-new-strong-pass-77").unwrap();
    s.rotate_keys(b"Pooja-new-strong-pass-77").unwrap();
    s.put(&s.owner_identity(), b"after rotation").unwrap();
    drop(s);
    let s = Store::options()
        .open(&path, b"Pooja-new-strong-pass-77")
        .unwrap();
    assert!(s.is_fips());
    assert_eq!(&*s.get_for("Pooja Gosika", id).unwrap(), b"Gosika");
    s.verify().unwrap();
    drop(s);
    // Every record and key slot names the FIPS cipher.
    for e in read_entries(&path) {
        if e["type"] == "record" {
            assert_eq!(e["cipher"], LAYERED_FIPS);
        }
        if e["type"] == "key_slot" {
            assert_eq!(e["cipher"], LAYERED_FIPS);
            assert!(e["kdf"].is_null() || e["kdf"]["memory_kib"] == 0);
        }
    }
    audit_file(&path).unwrap();
    if let Ok(out) = Command::new("python3")
        .args(["tools/verify/vathidb_verify.py".as_ref(), path.as_os_str()])
        .output()
    {
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.starts_with("ok"), "python said {said}");
    }
}

#[test]
fn pbkdf2_settings_outside_the_limits_are_refused() {
    let weak = KdfParams {
        iterations: 1000,
        ..KdfParams::FIPS
    };
    assert!(weak.validate().is_err());
    assert!(KdfParams::FIPS.validate().is_ok());
    assert!(
        Store::options()
            .kdf(weak)
            .open(tmp("fips-weak"), PASSWORD)
            .is_err()
    );
}
