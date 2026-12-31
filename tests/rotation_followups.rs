//! Key rotation: an audited session moves to the new keys, the keyring is sealed again, a full
//! set of slots refuses another, and a change whose anchor save failed says it is in force.

mod common;

use common::sim::{Fault, MemAnchor, SimDisk};
use common::{PASSWORD, open, tmp};
use vathidb::store::SlotKind;
use vathidb::{KdfParams, KeyFile, RecoveryKey, Store, VathiDbError};

const P2: &[u8] = b"Pooja-Gosika-second-pass-88";
const P3: &[u8] = b"Pooja-Gosika-third-pass-99";

fn log_path(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("vathidb-{name}-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// The owner answers a leaked password: change it and rotate the keys inside one audited
/// session, then runs a query in that same session. The leaker, with an old copy of the file
/// and the old password, must not read that query.
#[test]
fn lines_logged_after_a_rotation_in_the_same_session_are_hidden_from_the_old_root() {
    let path = tmp("rot-audited-same-session");
    let log = log_path("rot-audited-same-session");
    let old = tmp("rot-audited-same-session-old");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.insert(&me, "people", "p1", br#"{"name":"Pooja"}"#)
        .unwrap();
    drop(s.audited(&log).unwrap());
    std::fs::copy(&path, &old).unwrap();
    {
        let mut a = s.audited(&log).unwrap();
        a.change_password(P2).unwrap();
        a.rotate_keys(P2).unwrap();
        a.sql("SELECT name FROM people WHERE name = 'Pooja Gosika secret'")
            .unwrap();
    }
    drop(s);
    let mut thief = open(&old, PASSWORD).unwrap();
    let read = thief.audited(&log).map(|a| {
        a.read_log(&log)
            .unwrap()
            .0
            .into_iter()
            .map(|(e, d)| format!("{}:{d}", e.action))
            .collect::<Vec<_>>()
    });
    drop(thief);
    let mut owner = open(&path, P2).unwrap();
    let owner_sees = owner
        .audited(&log)
        .map(|a| a.read_log(&log).unwrap().0.len());
    eprintln!("the owner's next audited session after the thief's line: {owner_sees:?}");
    if let Ok(lines) = &read {
        assert!(
            !lines.iter().any(|l| l.contains("secret")),
            "the old password reads a query made after the rotation: {lines:?}"
        );
    }
}

/// A rotation whose file write fails after the new slots reached the disk: the new recovery key
/// is not returned, and the old one no longer opens. Nobody holds a recovery key any more.
#[test]
fn a_rotation_that_fails_after_writing_does_not_lose_the_recovery_key() {
    let mut lost = Vec::new();
    for step in 1..40 {
        let disk = SimDisk::default();
        let anchor = MemAnchor::default();
        let path = tmp(&format!("rot-sim-{step}"));
        let opts = || {
            Store::options()
                .kdf(KdfParams::MINIMUM)
                .anchor(anchor.clone())
                .storage(disk.clone())
        };
        let mut s = opts().open(&path, PASSWORD).unwrap();
        let me = s.owner_identity();
        s.put(&me, b"Pooja").unwrap();
        let old_key = s.add_recovery_key().unwrap();
        let base = disk.steps();
        disk.inject(base + step, Fault::FailedSync);
        let result = s.rotate_keys(PASSWORD);
        drop(s);
        if result.is_ok() {
            continue;
        }
        let old_opens = opts().open_with_recovery_key(&path, &old_key).is_ok();
        let password_opens = opts().open(&path, PASSWORD).is_ok();
        let slots = opts()
            .open(&path, PASSWORD)
            .map(|s| s.key_slots())
            .unwrap_or_default();
        if !old_opens && slots.contains(&SlotKind::Recovery) {
            lost.push(format!(
                "step {step}: {:?}, password opens: {password_opens}",
                result.err()
            ));
        }
    }
    assert!(
        lost.is_empty(),
        "rotate_keys failed, the old recovery key no longer opens, and a new recovery slot \
         holds a key nobody was given: {lost:?}"
    );
}

#[test]
fn rotation_keeps_old_records_and_retires_old_secrets() {
    let path = tmp("rot-basic");
    let old = tmp("rot-basic-old");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja one").unwrap();
    let r1 = s.add_recovery_key().unwrap();
    std::fs::copy(&path, &old).unwrap();
    s.change_password(P2).unwrap();
    let r2 = s.rotate_keys(P2).unwrap().expect("a new recovery key");
    let me = s.owner_identity();
    s.put(&me, b"Pooja two").unwrap();
    // A second rotation before any record, then a third after one.
    s.rotate_keys(P2).unwrap();
    let r3 = s.rotate_keys(P2).unwrap().unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja three").unwrap();
    drop(s);
    assert!(open(&path, PASSWORD).is_err());
    let o = || Store::options().kdf(KdfParams::MINIMUM);
    assert!(o().open_with_recovery_key(&path, &r1).is_err());
    assert!(o().open_with_recovery_key(&path, &r2).is_err());
    let s = o().open_with_recovery_key(&path, &r3).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"Pooja one");
    assert_eq!(*s.get(1).unwrap(), b"Pooja two");
    assert_eq!(*s.get(2).unwrap(), b"Pooja three");
    drop(s);
    let s = open(&path, P2).unwrap();
    assert_eq!(*s.get(2).unwrap(), b"Pooja three");
    drop(s);
    let s = open(&old, PASSWORD).unwrap();
    assert_eq!(s.len(), 1);
}

#[test]
fn key_file_replace_and_rotate_with_it() {
    let path = tmp("rot-keyfile");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja one").unwrap();
    let k1 = KeyFile::generate();
    let k2 = KeyFile::generate();
    s.use_key_file(PASSWORD, &k1).unwrap();
    assert!(matches!(
        s.rotate_keys(PASSWORD),
        Err(VathiDbError::KeyFileInUse)
    ));
    assert!(s.rotate_keys_with_key_file(PASSWORD, &k2).is_err());
    assert!(s.rotate_keys_with_key_file(P2, &k1).is_err());
    s.rotate_keys_with_key_file(PASSWORD, &k1).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja two").unwrap();
    s.use_key_file(P3, &k2).unwrap();
    drop(s);
    let o = || Store::options().kdf(KdfParams::MINIMUM);
    assert!(o().open_with_key_file(&path, PASSWORD, &k1).is_err());
    assert!(o().open_with_key_file(&path, P3, &k1).is_err());
    let mut s = o().open_with_key_file(&path, P3, &k2).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"Pooja two");
    s.stop_using_key_file(P3).unwrap();
    drop(s);
    assert!(o().open_with_key_file(&path, P3, &k2).is_err());
    let s = open(&path, P3).unwrap();
    assert_eq!(*s.get(0).unwrap(), b"Pooja one");
}

#[test]
fn recovery_shares_rebuild_only_their_own_key() {
    let k = RecoveryKey::generate();
    let shares = k.split(3, 5).unwrap();
    let parse = |i: usize| vathidb::RecoveryShare::parse(&shares[i].to_text()).unwrap();
    let back = RecoveryKey::combine(&[parse(4), parse(0), parse(2)]).unwrap();
    assert_eq!(back.to_text().as_str(), k.to_text().as_str());
    assert!(RecoveryKey::combine(&[parse(4), parse(0)]).is_err());
    assert!(RecoveryKey::combine(&[parse(4), parse(4), parse(1)]).is_err());
    let other = RecoveryKey::generate().split(3, 5).unwrap();
    let o = vathidb::RecoveryShare::parse(&other[1].to_text()).unwrap();
    assert!(RecoveryKey::combine(&[parse(4), parse(0), o]).is_err());
}

/// After a password change and a rotation, a subject made from then on must not be visible to
/// the old password: the keyring file is still sealed with the first epoch's keys.
#[test]
fn the_old_root_cannot_read_a_keyring_made_after_the_rotation() {
    let path = tmp("rot-keyring");
    let old = tmp("rot-keyring-old");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    std::fs::copy(&path, &old).unwrap();
    s.change_password(P2).unwrap();
    s.rotate_keys(P2).unwrap();
    let me = s.owner_identity();
    s.put_for("Pooja Gosika", &me, b"health note").unwrap();
    drop(s);
    let ring = |p: &std::path::Path| {
        let mut n = p.as_os_str().to_owned();
        n.push(".subjects");
        std::path::PathBuf::from(n)
    };
    std::fs::copy(ring(&path), ring(&old)).unwrap();
    let thief = open(&old, PASSWORD).unwrap();
    let seen = thief.has_subject("Pooja Gosika");
    let other = thief.has_subject("Pooja");
    assert!(
        seen.is_err(),
        "the old password reads the new keyring: Pooja Gosika {seen:?}, Pooja {other:?}"
    );
}

/// Seven members fill the file to its eight-slot limit with the password. A recovery key is
/// then added: the file is written with nine slots, which open refuses.
#[test]
fn a_recovery_key_on_a_full_set_of_slots_does_not_lock_the_database() {
    use vathidb::crypto::MemberKey;
    let path = tmp("rot-full-slots");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    for _ in 0..7 {
        s.add_member(&MemberKey::generate().public()).unwrap();
    }
    let added = s.add_recovery_key();
    let slots = s.key_slots().len();
    drop(s);
    let reopened = open(&path, PASSWORD).map(|s| s.len());
    let by_key = added.as_ref().ok().map(|k| {
        Store::options()
            .kdf(KdfParams::MINIMUM)
            .open_with_recovery_key(&path, k)
            .map(|s| s.len())
    });
    assert!(
        reopened.is_ok(),
        "add_recovery_key: {:?}, slots in memory: {slots}; reopen with the password: \
         {reopened:?}; with the new recovery key: {by_key:?}",
        added.as_ref().map(|_| "Ok(key)")
    );
}

/// An anchor whose saves can be made to fail, as an unreachable witness does.
#[derive(Clone, Default)]
struct FlakyAnchor(std::sync::Arc<std::sync::Mutex<(Option<String>, bool)>>);

impl vathidb::Anchor for FlakyAnchor {
    fn load(&self, _: &[u8]) -> Result<Option<String>, VathiDbError> {
        Ok(self.0.lock().unwrap().0.clone())
    }
    fn save(&self, _: &[u8], data: &str) -> Result<(), VathiDbError> {
        let mut g = self.0.lock().unwrap();
        if g.1 {
            return Err(VathiDbError::Io(std::io::Error::other("witness away")));
        }
        g.0 = Some(data.to_owned());
        Ok(())
    }
}

/// change_password says it failed when only the anchor save failed, yet the new password is
/// already on disk and the old one no longer opens.
#[test]
fn a_password_change_reported_as_failed_leaves_the_old_password_working() {
    let path = tmp("rot-flaky-anchor");
    let anchor = FlakyAnchor::default();
    let o = || {
        Store::options()
            .kdf(KdfParams::MINIMUM)
            .anchor(anchor.clone())
    };
    let mut s = o().open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    anchor.0.lock().unwrap().1 = true;
    let changed = s.change_password(P2);
    drop(s);
    anchor.0.lock().unwrap().1 = false;
    let old = o().open(&path, PASSWORD).map(|s| s.len());
    let new = o().open(&path, P2).map(|s| s.len());
    // The error says the change is in force, and the new password is the one that opens.
    assert!(
        matches!(changed, Err(VathiDbError::SavedNotAnchored(_))),
        "{changed:?}"
    );
    assert!(old.is_err() && new.is_ok(), "{old:?} {new:?}");
}
