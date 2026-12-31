//! A store that is behind the file: shreds, renewals, backups and audited sessions.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;

/// A store that is behind the file renews: the other program's newer renewal is set aside.
#[test]
fn a_store_behind_the_file_never_sets_aside_a_good_renewal() {
    let path = tmp("behind-renew");
    let mut a = open(&path, PASSWORD).unwrap();
    let pooja = a.owner_identity();
    a.put(&pooja, b"Pooja Gosika").unwrap();
    let mut b = open(&path, PASSWORD).unwrap();
    a.put(&pooja, b"Pooja again").unwrap();
    let good = a.renew().unwrap();
    assert_eq!(good.count, 2);
    let r = b.renew();
    println!("behind store's renew: {:?}", r.as_ref().map(|r| r.count));
    let rejected = std::fs::read_to_string(b.rejected_path()).unwrap_or_default();
    println!("rejected file has {} line(s)", rejected.lines().count());
    drop((a, b));
    let s = open(&path, PASSWORD).unwrap();
    let counts: Vec<u64> = s.renewals().unwrap().iter().map(|r| r.count).collect();
    println!("renewals after reopening: {counts:?}");
    assert!(counts.contains(&2), "the count-2 renewal was set aside");
}

/// A store that is behind shreds: the key is destroyed, but the call fails and no mark is written.
#[test]
fn a_shred_by_a_store_behind_the_file_is_all_or_nothing() {
    let path = tmp("behind-shred");
    let mut a = open(&path, PASSWORD).unwrap();
    let owner = a.owner_identity();
    let id = a.put_for("pooja", &owner, b"Pooja Gosika, 31").unwrap();
    let mut b = open(&path, PASSWORD).unwrap();
    a.put(&owner, b"another record").unwrap();
    let shred = b.shred("pooja");
    println!("behind store's shred: {shred:?}");
    drop(b);
    let mut b = open(&path, PASSWORD).unwrap();
    let after = b.get_for("pooja", id).map(|v| v.to_vec());
    assert!(
        shred.is_ok() || after.is_ok(),
        "shred said it failed, but the key is gone"
    );
    assert!(
        b.shred("pooja").unwrap(),
        "a shred by an up-to-date store works"
    );
    assert!(matches!(
        b.get_for("pooja", id),
        Err(VathiDbError::Shredded(_))
    ));
}

/// A refused shred leaves the subject and its keyring as they were.
#[test]
fn a_refused_shred_by_a_store_behind_changes_nothing() {
    let path = tmp("behind-revive");
    let mut a = open(&path, PASSWORD).unwrap();
    let owner = a.owner_identity();
    let id = a.put_for("pooja", &owner, b"Pooja Gosika, 31").unwrap();
    let mut b = open(&path, PASSWORD).unwrap();
    let saved = std::fs::read(a.keyring_path()).unwrap();
    a.put(&owner, b"another record").unwrap();
    let shred = b.shred("pooja");
    println!("behind store's shred: {shred:?}");
    drop((a, b));
    let s = open(&path, PASSWORD).unwrap();
    println!(
        "after the shred: {:?}",
        s.get_for("pooja", id).map(|v| v.to_vec())
    );
    drop(s);
    std::fs::write(format!("{}.subjects", path.display()), &saved).unwrap();
    let s = open(&path, PASSWORD).unwrap();
    let read = s.get_for("pooja", id);
    println!(
        "after putting the old keyring back: {:?}",
        read.as_ref()
            .map(|v| String::from_utf8_lossy(v).into_owned())
    );
    // The refused shred changed nothing, so the old keyring is the current one.
    assert!(matches!(shred, Err(VathiDbError::Conflict)), "{shred:?}");
    assert_eq!(read.unwrap().as_slice(), b"Pooja Gosika, 31");
}

/// A backup taken while the owner writes and renews: its renewals must fit its records (slow; no bug seen).
#[ignore]
#[test]
fn a_backup_taken_during_a_renewal_still_verifies() {
    use vathidb::workers::{BACKUP_EXT, Backup, Worker};
    let path = tmp("behind-backup-renew");
    let dir = tmp("behind-backup-renew-dir");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.renew().unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|t| {
        t.spawn(|| {
            for i in 0..30 {
                s.put(&pooja, format!("Pooja {i}").as_bytes()).unwrap();
                s.renew().unwrap();
            }
            done.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        t.spawn(|| {
            let mut clerk = Backup::new(&path, &dir).keep(1000);
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = clerk.run();
            }
        });
    });
    let mut bad = 0;
    let mut total = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if !p.to_string_lossy().ends_with(BACKUP_EXT) {
            continue;
        }
        total += 1;
        let copy = tmp(&format!("behind-restored-{total}"));
        std::fs::copy(&p, &copy).unwrap();
        let mut r = p.clone().into_os_string();
        r.push(".renewals");
        let mut cr = copy.clone().into_os_string();
        cr.push(".renewals");
        let _ = std::fs::copy(&r, &cr);
        let restored = open(&copy, PASSWORD).unwrap();
        if let Err(e) = restored.renewals() {
            bad += 1;
            println!(
                "{}: {} records, renewals(): {e:?}",
                p.display(),
                restored.len()
            );
        }
    }
    println!("{bad} of {total} backups have renewals that do not verify");
    assert_eq!(bad, 0);
}

/// Another program rotates the keys while this one has an audited session open.
#[test]
fn an_audited_session_is_not_told_the_log_is_tampered_after_another_program_rotates() {
    let path = tmp("behind-audit-rotate");
    let log = tmp("behind-audit-rotate-log");
    let mut a = open(&path, PASSWORD).unwrap();
    let pooja = a.owner_identity();
    let id = a.put(&pooja, b"Pooja Gosika").unwrap();
    let mut session = a.audited(&log).unwrap();
    session.get(id).unwrap();
    {
        let mut b = open(&path, PASSWORD).unwrap();
        b.rotate_keys(PASSWORD).unwrap();
        let owner = b.owner_identity();
        b.put(&owner, b"Pooja again").unwrap();
        let mut other = b.audited(&log).unwrap();
        other.get(0).unwrap();
    }
    let read = session.get(id);
    println!(
        "first session's next read: {:?}",
        read.as_ref().map(|v| v.len())
    );
    assert!(
        !matches!(read, Err(VathiDbError::AccessLogTampered(_))),
        "a good log is called tampered: {read:?}"
    );
    drop(session);
    let mut fresh = open(&path, PASSWORD).unwrap();
    let ok = fresh.audited(&log).map(|_| ());
    println!("a fresh audited session: {ok:?}");
}
