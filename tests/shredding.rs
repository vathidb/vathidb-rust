//! Crypto-shredding: destroying a subject's key makes its records unreadable, and the log still
//! verifies.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;
use vathidb::store::audit_file;

#[test]
fn a_shredded_subject_is_gone_and_the_log_still_verifies() {
    let path = tmp("shred-gone");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let pooja = s.put_for("pooja", &owner, b"Pooja Gosika, 31").unwrap();
    let gosika = s.put_for("gosika", &owner, b"Gosika, 27").unwrap();
    assert_eq!(*s.get_for("pooja", pooja).unwrap(), b"Pooja Gosika, 31");
    assert!(s.shred("pooja").unwrap());
    assert!(!s.shred("pooja").unwrap());
    assert!(matches!(
        s.get_for("pooja", pooja),
        Err(VathiDbError::Shredded(_))
    ));
    assert_eq!(*s.get_for("gosika", gosika).unwrap(), b"Gosika, 27");
    drop(s);

    let s = open(&path, PASSWORD).unwrap();
    assert!(!s.has_subject("pooja").unwrap());
    assert!(matches!(
        s.get_for("pooja", pooja),
        Err(VathiDbError::Shredded(_))
    ));
    assert_eq!(*s.get_for("gosika", gosika).unwrap(), b"Gosika, 27");
    assert!(audit_file(&path).is_ok());
}

#[test]
fn records_and_keyring_never_hold_the_plaintext_or_the_name() {
    let path = tmp("shred-private");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let id = s.put_for("pooja", &owner, b"Pooja Gosika").unwrap();
    let raw = s.get(id).unwrap();
    assert!(!raw.windows(5).any(|w| w == b"Pooja"));
    let ring = std::fs::read(s.keyring_path()).unwrap();
    assert!(!ring.windows(5).any(|w| w == b"pooja"));
}

#[test]
fn one_subject_cannot_read_another_subjects_records() {
    let path = tmp("shred-cross");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let id = s.put_for("pooja", &owner, b"Pooja Gosika").unwrap();
    s.put_for("gosika", &owner, b"Gosika").unwrap();
    assert!(s.get_for("gosika", id).is_err());
}

#[test]
fn a_keyring_from_another_database_is_refused() {
    let (a, b) = (tmp("shred-a"), tmp("shred-b"));
    let mut sa = open(&a, PASSWORD).unwrap();
    let owner = sa.owner_identity();
    sa.put_for("pooja", &owner, b"Pooja").unwrap();
    let mut sb = open(&b, PASSWORD).unwrap();
    let owner_b = sb.owner_identity();
    sb.put_for("pooja", &owner_b, b"Pooja").unwrap();
    std::fs::copy(sa.keyring_path(), sb.keyring_path()).unwrap();
    assert!(matches!(
        sb.has_subject("pooja"),
        Err(VathiDbError::KeyringCorrupt)
    ));
}

#[test]
fn subject_keys_survive_a_key_rotation() {
    let path = tmp("shred-rotate");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let id = s.put_for("pooja", &owner, b"Pooja Gosika").unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let owner = s.owner_identity();
    let later = s.put_for("pooja", &owner, b"Pooja again").unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(*s.get_for("pooja", id).unwrap(), b"Pooja Gosika");
    assert_eq!(*s.get_for("pooja", later).unwrap(), b"Pooja again");
}

#[test]
fn programs_adding_subjects_at_once_keep_each_others_keys() {
    let path = tmp("shred-race");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    s.put(&owner, b"Pooja Gosika").unwrap();
    drop(s);
    let ready = std::sync::Barrier::new(8);
    let results: Vec<_> = std::thread::scope(|t| {
        let runs: Vec<_> = (0..8)
            .map(|i| {
                let (path, ready) = (&path, &ready);
                t.spawn(move || {
                    let mut s = open(path, PASSWORD).unwrap();
                    let owner = s.owner_identity();
                    ready.wait();
                    s.put_for(&format!("pooja-{i}"), &owner, b"Pooja Gosika")
                })
            })
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    });
    // A program that wrote keeps its key; one that lost the race changed nothing.
    let s = open(&path, PASSWORD).unwrap();
    for (i, r) in results.iter().enumerate() {
        let kept = s.has_subject(&format!("pooja-{i}")).unwrap();
        match r {
            Ok(_) => assert!(kept, "lost the key of pooja-{i}"),
            Err(e) => {
                assert!(matches!(e, VathiDbError::Conflict), "{e:?}");
                assert!(!kept, "pooja-{i} failed but kept a key");
            }
        }
    }
    assert!(results.iter().any(Result::is_ok));
}

#[test]
fn a_record_from_before_a_shred_stays_shredded_when_the_subject_gets_a_new_key() {
    let path = tmp("shred-new-key");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let first = s.put_for("pooja", &owner, b"Pooja Gosika, 31").unwrap();
    assert!(s.shred("pooja").unwrap());
    let second = s.put_for("pooja", &owner, b"Pooja Gosika, 32").unwrap();
    assert!(matches!(
        s.get_for("pooja", first),
        Err(VathiDbError::Shredded(_))
    ));
    assert_eq!(*s.get_for("pooja", second).unwrap(), b"Pooja Gosika, 32");
}

#[test]
fn a_keyring_put_back_from_before_a_shred_is_refused() {
    let path = tmp("shred-old-ring");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let pooja = s.put_for("pooja", &owner, b"Pooja Gosika, 31").unwrap();
    let saved = std::fs::read(s.keyring_path()).unwrap();
    assert!(s.shred("pooja").unwrap());
    let gosika = s.put_for("gosika", &owner, b"Gosika, 27").unwrap();
    std::fs::write(s.keyring_path(), &saved).unwrap();
    for (subject, id) in [("pooja", pooja), ("gosika", gosika)] {
        let read = s.get_for(subject, id);
        assert!(
            matches!(read, Err(VathiDbError::KeyringOutdated)),
            "{read:?}"
        );
    }
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    let read = s.get_for("pooja", pooja);
    assert!(
        matches!(read, Err(VathiDbError::KeyringOutdated)),
        "{read:?}"
    );
    assert!(audit_file(&path).is_ok());
}

#[test]
fn a_record_read_for_the_wrong_subject_is_not_called_tampered() {
    let mut s = open(tmp("shred-wrong-subject"), PASSWORD).unwrap();
    let me = s.owner_identity();
    let id = s.put_for("pooja", &me, b"Pooja Gosika").unwrap();
    s.put_for("gosika", &me, b"another").unwrap();
    assert!(matches!(
        s.get_for("gosika", id),
        Err(VathiDbError::Shredded(_))
    ));
}
