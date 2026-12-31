//! Key rotation keeps the owner's strength and the first keys; signer keys are never silently
//! ignored; copied seals, a rewrite under an open store and a lost checkpoint are handled.

mod common;

use std::fs;
use std::time::Duration;

use common::log::edit_entries;
use common::{PASSWORD, open, tmp};
use vathidb::signing::{Identity, Level};
use vathidb::store::{audit_file, checkpoint_path};
use vathidb::{Labels, VathiDbError};

const NEW_PASSWORD: &[u8] = b"Gosika's second long passphrase";

#[test]
fn the_access_log_and_keyring_survive_a_rotation_before_any_record() {
    let path = tmp("rotate-empty");
    let log = tmp("rotate-empty-log");
    let mut s = open(&path, PASSWORD).unwrap();
    drop(s.audited(&log).unwrap());
    s.rotate_keys(PASSWORD).unwrap();
    drop(s);
    let mut s = open(&path, PASSWORD).unwrap();
    s.audited(&log)
        .unwrap()
        .sql("SELECT * FROM people")
        .unwrap();
    let me = s.owner_identity();
    let id = s.put_for("pooja", &me, b"Pooja Gosika").unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(&*s.get_for("pooja", id).unwrap(), b"Pooja Gosika");
}

#[test]
fn rotation_keeps_the_owner_at_its_level_with_slh_dsa() {
    let path = tmp("rotate-level");
    let mut s = open(&path, PASSWORD).unwrap();
    let before = s.owner_identity();
    assert_eq!(before.level(), Level::High);
    s.enable_slh(&before).unwrap();
    s.put(&before, b"Pooja").unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let after = s.owner_identity();
    assert_ne!(after.public_key(), before.public_key());
    assert_eq!(after.level(), Level::High);
    assert!(s.slh_enabled(&after.public_key()));
    s.put(&after, b"Pooja Gosika").unwrap();
    drop(s);
    open(&path, PASSWORD).unwrap().verify().unwrap();
}

#[test]
fn a_different_key_for_a_known_signer_is_refused_or_raises_its_level() {
    let mut s = open(tmp("trust-keys"), PASSWORD).unwrap();
    let laptop = Identity::generate().at_level(Level::Standard);
    s.trust(&laptop.public()).unwrap();
    s.trust(&laptop.public()).unwrap();
    let mut wrong = laptop.public();
    wrong.ml_dsa = Identity::generate()
        .at_level(Level::Standard)
        .public()
        .ml_dsa;
    assert!(matches!(s.trust(&wrong), Err(VathiDbError::InvalidKey(_))));
    // A stronger key alone is refused; with the laptop's own proof it raises the level.
    let high = laptop.at_level(Level::High);
    assert!(matches!(
        s.trust(&high.public()),
        Err(VathiDbError::InvalidKey(_))
    ));
    let raise = vathidb::store::KeyRaise::by(&high, Level::Standard, s.salt());
    s.trust_raised(&raise).unwrap();
    assert_eq!(s.signer_level(&laptop.public_key()), Some(Level::High));
    s.put(&laptop.at_level(Level::High), b"from Pooja's laptop")
        .unwrap();
}

#[test]
fn a_signer_seed_from_before_the_rename_gets_a_clear_message() {
    let mut s = open(tmp("legacy-seed"), PASSWORD).unwrap();
    let seed = [7u8; 32];
    let legacy = Identity::from_seed(&seed, Labels::Legacy);
    s.trust(&legacy.public()).unwrap();
    let err = s.put(&Identity::from_bytes(&seed), b"Pooja").unwrap_err();
    assert!(err.to_string().contains("Labels::Legacy"), "{err}");
    s.put(&legacy, b"Pooja").unwrap();
}

#[test]
fn a_copied_seal_and_commit_are_refused() {
    let path = tmp("seal-copied");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.batch(|b| {
        b.put(&me, b"Pooja")?;
        b.put(&me, b"Pooja Gosika")
    })
    .unwrap();
    drop(s);
    edit_entries(&path, |e| {
        let tail = e[e.len() - 2..].to_vec();
        assert_eq!(
            (&tail[0]["type"], &tail[1]["type"]),
            (&"seal".into(), &"commit".into())
        );
        e.extend(tail);
    });
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VathiDbError::Corrupt(_))
    ));
    assert!(audit_file(&path).is_err());
}

#[test]
fn verify_after_another_program_rewrote_the_file_says_conflict() {
    let path = common::two_records("verify-rewritten");
    let a = open(&path, PASSWORD).unwrap();
    let mut b = open(&path, PASSWORD).unwrap();
    b.add_recovery_key().unwrap();
    assert!(matches!(a.verify(), Err(VathiDbError::Conflict)));
    assert_eq!(&*a.get(1).unwrap(), b"second");
}

#[test]
fn a_password_change_writes_a_new_checkpoint() {
    let path = common::two_records("rewrite-checkpoint");
    let mut s = open(&path, PASSWORD).unwrap();
    s.checkpoint().unwrap();
    let saved = || {
        fs::metadata(checkpoint_path(&path))
            .unwrap()
            .modified()
            .unwrap()
    };
    let before = saved();
    std::thread::sleep(Duration::from_millis(20));
    s.change_password(NEW_PASSWORD).unwrap();
    assert!(saved() > before, "the checkpoint was not renewed");
}

#[test]
fn a_rewritten_file_with_several_batches_still_opens() {
    let path = tmp("seal-rewrite");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    for text in [b"Pooja", b"Gosik"] {
        s.batch(|b| {
            b.put(&me, text)?;
            b.put(&me, text)
        })
        .unwrap();
    }
    s.put(&me, b"Pooja Gosika").unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    drop(s);
    assert_eq!(open(&path, NEW_PASSWORD).unwrap().len(), 5);
    audit_file(&path).unwrap();
}
