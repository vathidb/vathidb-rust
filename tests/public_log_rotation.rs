//! The public log after a key rotation, a broken log, a huge entry number, and a renewal made
//! by a store that is behind.

mod common;

use std::fs;

use common::{PASSWORD, open, tmp, two_records};
use vathidb::witness::public_log::{self, check, entry};
use vathidb::{KdfParams, Store};

const NEW_PASSWORD: &[u8] = b"Pooja-Gosika-new-pass-2026!";

/// A retired owner key, known to whoever learned the old password, signs a whole forged history
/// that check-log accepts when given the keys as the README says (old, then new).
#[test]
fn a_retired_key_cannot_forge_a_history_past_its_rotation() {
    let (path, real) = (tmp("plog-rot"), tmp("plog-rot").with_extension("log"));
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja 0").unwrap();
    s.put(&me, b"Pooja 1").unwrap();
    s.publish(&real).unwrap();
    let old = s.checkpoint_vkey();
    // Someone copied the file and learned the password; the owner rotates and changes it.
    let stolen = tmp("plog-rot-stolen");
    fs::copy(&path, &stolen).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja 2").unwrap();
    s.publish(&real).unwrap();
    let new = s.checkpoint_vkey();
    assert_ne!(old, new);
    // The handover the new key wrote lets the real log check with the keys alone.
    assert_eq!(check(&real, &[&old, &new]).unwrap().count, 3);
    // Without the handover, two keys with no count for the old one are refused.
    let copy = tmp("plog-rot-copy").with_extension("log");
    let _ = fs::remove_dir_all(&copy);
    fs::create_dir_all(&copy).unwrap();
    for f in ["0.checkpoint", "1.checkpoint", "1.proof"] {
        fs::copy(real.join(f), copy.join(f)).unwrap();
    }
    assert!(check(&copy, &[&old, &new]).is_err());
    assert_eq!(check(&copy, &[&format!("{old}@2"), &new]).unwrap().count, 3);

    // The attacker opens the stolen copy with the old password, writes, publishes.
    let mut a = Store::options()
        .kdf(KdfParams::MINIMUM)
        .accept_older_copy(true)
        .open(&stolen, PASSWORD)
        .unwrap();
    let me = a.owner_identity();
    for i in 0..5 {
        a.put(&me, format!("forged by gosika {i}").as_bytes())
            .unwrap();
    }
    let forged = tmp("plog-rot-forged").with_extension("log");
    fs::create_dir_all(&forged).unwrap();
    fs::copy(
        entry(&real, 0, "checkpoint"),
        entry(&forged, 0, "checkpoint"),
    )
    .unwrap();
    a.publish(&forged).unwrap();
    let got = check(&forged, &[&old, &new]);
    println!("forged log with keys [old, new]: {got:?}");
    assert!(
        got.is_err(),
        "a history the owner never wrote, signed only by the retired key, was accepted"
    );
}

/// A store that is behind moves another program's valid, newer renewal out of the renewals file.
#[test]
fn renew_from_a_store_that_is_behind_keeps_the_newer_renewal() {
    let path = two_records("plog-renew-behind");
    let mut a = open(&path, PASSWORD).unwrap();
    let mut b = open(&path, PASSWORD).unwrap();
    let me = b.owner_identity();
    b.put(&me, b"Pooja third").unwrap();
    let rb = b.renew().unwrap();
    drop(b);
    let ra = a.renew();
    println!(
        "b renewed {} records; a (behind) renew: {:?}",
        rb.count,
        ra.as_ref().map(|r| r.count)
    );
    drop(a);
    let s = open(&path, PASSWORD).unwrap();
    let counts: Vec<u64> = s.renewals().unwrap().iter().map(|r| r.count).collect();
    let rejected = fs::read_to_string(s.rejected_path()).unwrap_or_default();
    println!(
        "renewals after reopen: {counts:?}; rejected lines: {}",
        rejected.lines().count()
    );
    assert!(
        counts.contains(&3),
        "the other program's newer renewal was moved out of the renewals file"
    );
}

/// publish only checks the last checkpoint; a log check-log refuses is still extended with Ok.
#[test]
fn publish_refuses_a_log_that_check_log_refuses() {
    let (path, dir) = (tmp("plog-midlog"), tmp("plog-midlog").with_extension("log"));
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    for i in 0..3 {
        s.put(&me, format!("Pooja {i}").as_bytes()).unwrap();
        s.publish(&dir).unwrap();
    }
    let vkey = s.checkpoint_vkey();
    // A planted older, genuine checkpoint in the middle of the log.
    fs::copy(entry(&dir, 0, "checkpoint"), entry(&dir, 1, "checkpoint")).unwrap();
    let before = check(&dir, &[&vkey]);
    s.put(&me, b"Pooja 3").unwrap();
    let published = s.publish(&dir).map(|h| h.count);
    let after = check(&dir, &[&vkey]);
    println!("check before: {before:?}\npublish: {published:?}\ncheck after: {after:?}");
    assert!(
        before.is_ok() || published.is_err(),
        "publish said Ok on a log that check-log refuses"
    );
}

/// A file named after the largest u64 makes `len` overflow.
#[test]
fn a_huge_entry_number_is_refused_not_a_crash() {
    let (path, dir) = (tmp("plog-max"), tmp("plog-max").with_extension("log"));
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja").unwrap();
    s.publish(&dir).unwrap();
    s.put(&me, b"Pooja Gosika").unwrap();
    s.publish(&dir).unwrap();
    let first = fs::read_to_string(entry(&dir, 0, "checkpoint")).unwrap();
    fs::write(dir.join(format!("{}.checkpoint", u64::MAX)), "x").unwrap();
    let len = std::panic::catch_unwind(|| public_log::len(&dir));
    println!(
        "len: {:?}",
        len.as_ref().map(|r| r.as_ref().map_err(|e| e.to_string()))
    );
    s.put(&me, b"Pooja again").unwrap();
    let published = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.publish(&dir)));
    let first_after = fs::read_to_string(entry(&dir, 0, "checkpoint")).unwrap();
    println!(
        "publish: {:?}; entry 0 unchanged: {}",
        published
            .as_ref()
            .map(|r| r.as_ref().map(|h| h.count).map_err(|e| e.to_string())),
        first == first_after
    );
    assert!(
        matches!(len, Ok(Err(_))),
        "len must refuse the name, not panic or wrap"
    );
    assert_eq!(first, first_after, "entry 0 was overwritten");
}
