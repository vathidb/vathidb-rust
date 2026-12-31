//! Backup clerk and restore tester: verified copies that are proven to restore.

mod common;

use common::{PASSWORD, tmp, two_records};
use vathidb::workers::{BACKUP_EXT, Backup, RestoreTester, Worker, backups};

#[test]
fn the_clerk_saves_only_changes_and_keeps_the_newest() {
    let path = two_records("bk-keep");
    let dir = tmp("bk-keep-dir");
    let mut clerk = Backup::new(&path, &dir).keep(2);
    assert!(clerk.run().unwrap().starts_with("saved"));
    assert_eq!(clerk.run().unwrap(), "unchanged, no new backup");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for text in [b"one", b"two"] {
        s.put(&pooja, text).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        clerk.run().unwrap();
    }
    let kept = backups(&dir).unwrap();
    assert_eq!(kept.len(), 2);
    assert_eq!(
        std::fs::read(kept.last().unwrap()).unwrap(),
        std::fs::read(&path).unwrap()
    );
}

#[test]
fn a_tampered_database_is_never_backed_up() {
    let path = two_records("bk-tamper");
    let dir = tmp("bk-tamper-dir");
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(Backup::new(&path, &dir).run().is_err());
    assert!(backups(&dir).unwrap().is_empty());
}

#[test]
fn the_tester_restores_the_newest_backup_and_catches_problems() {
    let dir = tmp("bk-restore-dir");
    let mut tester = RestoreTester::new(&dir);
    assert!(tester.run().is_err());
    let path = two_records("bk-restore");
    Backup::new(&path, &dir).run().unwrap();
    assert!(
        tester
            .run()
            .unwrap()
            .ends_with("restores 2 verified records")
    );
    let newest = backups(&dir).unwrap().pop().unwrap();
    let bytes = std::fs::read(&newest).unwrap();
    std::fs::write(&newest, &bytes[..bytes.len() - 5]).unwrap();
    assert!(tester.run().is_err());
}

#[test]
fn the_clerk_backs_up_key_changes_that_write_no_record() {
    let path = two_records("bk-keys");
    let dir = tmp("bk-keys-dir");
    let _ = std::fs::remove_dir_all(&dir);
    let mut clerk = Backup::new(&path, &dir).keep(10);
    clerk.run().unwrap();
    // Pooja adds a recovery key, then rotates a leaked password; neither writes a record.
    let new_password = b"Pooja-Gosika-new-Lunar-77";
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.add_recovery_key().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    assert!(clerk.run().unwrap().starts_with("saved"));
    s.change_password(new_password).unwrap();
    drop(s);
    std::thread::sleep(std::time::Duration::from_millis(2));
    assert!(clerk.run().unwrap().starts_with("saved"));
    let newest = backups(&dir).unwrap().pop().unwrap();
    let copy = tmp("bk-keys-copy");
    std::fs::copy(&newest, &copy).unwrap();
    assert!(common::open(&copy, PASSWORD).is_err());
    assert!(common::open(&copy, new_password).is_ok());
}

#[test]
fn a_backup_dated_in_the_future_is_reported_and_new_backups_survive() {
    let path = two_records("bk-future");
    let dir = tmp("bk-future-dir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Someone who can write the folder plants an old copy with a far-future name.
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let planted = dir.join(format!(
        "{name}.{:015}.{BACKUP_EXT}",
        999_999_999_999_999u64
    ));
    std::fs::copy(&path, &planted).unwrap();
    let mut clerk = Backup::new(&path, &dir).keep(1);
    let err = clerk.run().unwrap_err().to_string();
    assert!(err.contains("dated in the future"), "{err}");
    assert!(RestoreTester::new(&dir).run().is_err());
    // Once it is removed, the backup just saved is always the one kept.
    std::fs::remove_file(&planted).unwrap();
    clerk.run().unwrap();
    let kept = backups(&dir).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        std::fs::read(&kept[0]).unwrap(),
        std::fs::read(&path).unwrap()
    );
}
