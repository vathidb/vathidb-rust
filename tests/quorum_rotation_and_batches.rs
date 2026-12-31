//! A lagging anchor in a quorum, a shared witness handle, a refused write in a batch, the access
//! log after a key rotation, and rotating a database that uses a key file.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::{PASSWORD, tmp};
use vathidb::access::verify_access_log_epochs;
use vathidb::crypto::KeyFile;
use vathidb::signing::{Identity, Level};
use vathidb::witness::{QuorumAnchor, Witness};
use vathidb::{Anchor, FileAnchor, KdfParams, Store, VathiDbError};

/// An anchor keeper that is away: every request fails.
struct Away;

impl Anchor for Away {
    fn load(&self, _: &[u8]) -> Result<Option<String>, VathiDbError> {
        Err(VathiDbError::Witness("away".into()))
    }
    fn save(&self, _: &[u8], _: &str) -> Result<(), VathiDbError> {
        Err(VathiDbError::Witness("away".into()))
    }
}

fn quorum(dirs: &[PathBuf], first_away: bool) -> QuorumAnchor {
    let all = dirs.iter().enumerate().map(|(i, d)| match (i, first_away) {
        (0, true) => Box::new(Away) as Witness,
        _ => Box::new(FileAnchor::new(d)) as Witness,
    });
    QuorumAnchor::new(all.collect(), 2).unwrap()
}

fn open(path: &PathBuf, anchor: impl Anchor + 'static) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .anchor(anchor)
        .open(path, PASSWORD)
}

#[test]
fn a_copy_from_before_a_key_change_is_refused_when_the_first_anchor_lags() {
    let path = tmp("pooja-quorum-lag");
    let dirs: Vec<PathBuf> = (0..3)
        .map(|i| tmp(&format!("pooja-quorum-lag-{i}")))
        .collect();
    let mut s = open(&path, quorum(&dirs, false)).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"from Pooja").unwrap();
    drop(s);
    let old = std::fs::read(&path).unwrap();
    let mut s = open(&path, quorum(&dirs, true)).unwrap();
    s.trust(&Identity::generate().public()).unwrap();
    drop(s);
    std::fs::write(&path, old).unwrap();
    let err = open(&path, quorum(&dirs, false)).err().unwrap();
    assert!(err.to_string().contains("rollback"), "{err}");
}

#[test]
fn a_shared_anchor_still_works_and_stays_in_reach() {
    let path = tmp("pooja-shared-anchor");
    let shared = Arc::new(FileAnchor::new(tmp("pooja-shared-anchor-dir")));
    let mut s = open(&path, Arc::clone(&shared)).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"from Pooja").unwrap();
    assert!(Arc::strong_count(&shared) >= 2);
    drop(s);
    let salt = vathidb::store::database_salt(&path).unwrap();
    assert!(shared.load(&salt).unwrap().is_some());
}

#[test]
fn a_refused_write_in_a_batch_does_not_spoil_the_accepted_ones() {
    let path = tmp("pooja-batch-refused");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    let weak = pooja.at_level(Level::Standard);
    s.batch(|b| {
        assert!(matches!(
            b.put(&weak, b"too weak"),
            Err(VathiDbError::WeakSigner(_))
        ));
        b.put(&pooja, b"from Pooja Gosika")
    })
    .unwrap();
    drop(s);
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"from Pooja Gosika");
}

#[test]
fn the_access_log_checks_out_after_a_key_rotation() {
    let path = tmp("pooja-log-rotation");
    let log = tmp("pooja-log-rotation-log");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"from Pooja").unwrap();
    s.audited(&log).unwrap().get(0).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    s.audited(&log).unwrap().get(0).unwrap();
    let (events, _) = verify_access_log_epochs(&log, &s.access_log_signers().unwrap()).unwrap();
    assert!(events.len() >= 4);
}

#[test]
fn a_database_with_a_key_file_can_rotate_its_keys() {
    let path = tmp("pooja-rotate-key-file");
    let key = KeyFile::generate();
    let mut s = common::open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"from Pooja").unwrap();
    s.use_key_file(PASSWORD, &key).unwrap();
    let err = s.rotate_keys(PASSWORD).err().unwrap();
    assert!(
        err.to_string().contains("rotate_keys_with_key_file"),
        "{err}"
    );
    let before = s.owner_identity().public_key();
    s.rotate_keys_with_key_file(PASSWORD, &key).unwrap();
    assert_ne!(s.owner_identity().public_key(), before);
    drop(s);
    let s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .open_with_key_file(&path, PASSWORD, &key)
        .unwrap();
    assert_eq!(*s.get(0).unwrap(), b"from Pooja");
}
