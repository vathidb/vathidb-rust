//! Signature levels: a signer moves up to ML-DSA-87 and SLH-DSA-SHA2-256s, and never back down.

mod common;

use common::{PASSWORD, tmp};
use vathidb::VathiDbError;
use vathidb::signing::Level;
use vathidb::store::audit_file;
use vathidb::{KdfParams, Store};

/// A store whose owner starts at `Level::Standard`, as databases made before the default rose.
fn open(path: &std::path::Path, password: &[u8]) -> Result<Store, VathiDbError> {
    let opts = Store::options().kdf(KdfParams::MINIMUM);
    opts.level(Level::Standard).open(path, password)
}

#[test]
fn an_upgraded_signer_signs_new_records_at_the_high_level() {
    let path = tmp("levels-upgrade");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja standard").unwrap();
    s.upgrade_signer(&pooja.at_level(Level::High)).unwrap();
    let high = s.owner_identity();
    assert_eq!(high.level(), Level::High);
    assert_eq!(high.public_key(), pooja.public_key());
    s.put(&high, b"Pooja high").unwrap();
    assert!(matches!(
        s.put(&pooja, b"too weak"),
        Err(VathiDbError::WeakSigner(_))
    ));
    drop(s);

    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"Pooja standard");
    assert_eq!(*s.get(1).unwrap(), b"Pooja high");
    assert_eq!(s.signer_level(&pooja.public_key()), Some(Level::High));
    let audit = audit_file(&path).unwrap();
    assert_eq!(audit.signers[0].level, Some(Level::High));
}

#[test]
fn a_level_never_goes_down() {
    let path = tmp("levels-down");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.upgrade_signer(&pooja.at_level(Level::High)).unwrap();
    for level in Level::ALL {
        assert!(matches!(
            s.upgrade_signer(&pooja.at_level(level)),
            Err(VathiDbError::WeakSigner(_))
        ));
    }
}

#[test]
fn slh_keys_move_up_with_the_signer() {
    let path = tmp("levels-slh");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.enable_slh(&pooja).unwrap();
    s.upgrade_signer(&pooja.at_level(Level::High)).unwrap();
    let high = s.owner_identity();
    s.put(&high, b"Pooja Gosika").unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"Pooja Gosika");
    assert!(audit_file(&path).is_ok());
}

#[test]
fn a_minimum_level_refuses_weaker_writers() {
    let path = tmp("levels-min");
    let mut s = vathidb::Store::options()
        .kdf(vathidb::KdfParams::MINIMUM)
        .min_level(Level::High)
        .level(Level::Standard)
        .open(&path, PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    assert!(matches!(
        s.put(&pooja, b"Pooja"),
        Err(VathiDbError::WeakSigner(_))
    ));
    s.upgrade_signer(&pooja.at_level(Level::High)).unwrap();
    s.put(&s.owner_identity(), b"Pooja").unwrap();
}

#[test]
fn algorithm_identifiers_name_each_level() {
    assert_eq!(Level::Standard.ml_dsa(), "ml-dsa-65");
    assert_eq!(Level::High.ml_dsa(), "ml-dsa-87");
    assert_eq!(Level::Standard.slh_dsa(), "slh-dsa-sha2-128s");
    assert_eq!(Level::High.slh_dsa(), "slh-dsa-sha2-256s");
}

#[test]
fn new_stores_start_at_the_high_level() {
    let path = tmp("levels-default");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    assert_eq!(pooja.level(), Level::High);
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.signer_level(&pooja.public_key()), Some(Level::High));
    let audit = audit_file(&path).unwrap();
    assert_eq!(audit.signers[0].level, Some(Level::High));
}
