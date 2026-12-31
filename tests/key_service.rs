//! A key held by a device or key server stands in for a key file.

mod common;

use common::{PASSWORD, two_records};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use vathidb::crypto::{KeyCommand, KeyService};
use vathidb::store::database_salt;
use vathidb::workers::{KeyKeeper, Worker};
use vathidb::{KdfParams, KeyFile, RecoveryKey, Store, VathiDbError};
use zeroize::Zeroizing;

/// A device that computes a keyed function of the challenge, or fails when unplugged.
struct Device {
    seed: u8,
    plugged_in: bool,
}

impl KeyService for Device {
    fn answer(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        if !self.plugged_in {
            return Err(VathiDbError::BadSecret("no device".into()));
        }
        let key = vathidb::crypto::mac(&[self.seed; 32], challenge)?;
        Ok(Zeroizing::new(key.to_vec()))
    }
}

const DEVICE: Device = Device {
    seed: 7,
    plugged_in: true,
};

fn key_for(db: &std::path::Path, device: &Device) -> Result<KeyFile, VathiDbError> {
    KeyFile::from_service(device, &database_salt(db)?)
}

/// A database with two records that needs the password and the device.
fn on_device(name: &str) -> std::path::PathBuf {
    let path = two_records(name);
    let key = key_for(&path, &DEVICE).unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.use_key_file(PASSWORD, &key).unwrap();
    path
}

fn open_with(path: &std::path::Path, device: &Device) -> Result<Store, VathiDbError> {
    let key = key_for(path, device)?;
    Store::options().open_with_key_file(path, PASSWORD, &key)
}

#[test]
fn the_database_opens_only_with_its_device() {
    let path = on_device("ks-opens");
    let s = open_with(&path, &DEVICE).unwrap();
    assert_eq!(*s.get(1).unwrap(), b"second");
    drop(s);
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::KeyFileRequired)
    ));
    let other = Device {
        seed: 8,
        plugged_in: true,
    };
    assert!(open_with(&path, &other).is_err());
    let unplugged = Device {
        seed: 7,
        plugged_in: false,
    };
    assert!(open_with(&path, &unplugged).is_err());
}

#[test]
fn one_device_gives_every_database_its_own_key() {
    let (a, b) = (two_records("ks-own-a"), two_records("ks-own-b"));
    let text = |p: &std::path::Path| key_for(p, &DEVICE).unwrap().to_text();
    assert_eq!(text(&a).as_str(), text(&a).as_str());
    assert_ne!(text(&a).as_str(), text(&b).as_str());
}

#[test]
fn a_lost_device_is_replaced_with_the_recovery_key() {
    let path = on_device("ks-lost");
    let recovery = open_with(&path, &DEVICE)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let recovery = RecoveryKey::parse(&recovery.to_text()).unwrap();
    let mut s = Store::options()
        .open_with_recovery_key(&path, &recovery)
        .unwrap();
    let new = Device {
        seed: 9,
        plugged_in: true,
    };
    let key = key_for(&path, &new).unwrap();
    s.use_key_file(PASSWORD, &key).unwrap();
    drop(s);
    assert!(open_with(&path, &DEVICE).is_err(), "the old device is out");
    assert_eq!(*open_with(&path, &new).unwrap().get(0).unwrap(), b"first");
}

#[test]
fn the_salt_is_readable_in_old_files_too() {
    for name in ["v1.json", "v2.json", "v4.log"] {
        let path = std::path::Path::new("tests/fixtures").join(name);
        assert!(database_salt(&path).is_ok(), "{name}");
    }
    assert!(database_salt("Cargo.toml".as_ref()).is_err());
}

#[test]
fn the_key_keeper_checks_that_the_device_answers() {
    let path = on_device("ks-keeper");
    open_with(&path, &DEVICE)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let check = |device| {
        KeyKeeper::new(&path)
            .min_kdf(KdfParams::MINIMUM)
            .key_service(device)
            .run()
    };
    check(DEVICE).unwrap();
    let gone = check(Device {
        seed: 7,
        plugged_in: false,
    });
    assert!(gone.unwrap_err().to_string().contains("no device"));
}

/// A program that never answers, such as a token waiting for a touch.
fn silent_program(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("vathidb-{name}-{}", std::process::id()));
    std::fs::write(&path, "#!/bin/sh\nexec sleep 30\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn a_program_that_never_answers_is_stopped_at_its_time_limit() {
    let program = silent_program("ks-silent");
    let service = KeyCommand::new(&program).time_limit(Duration::from_millis(300));
    let t = Instant::now();
    let e = KeyFile::from_service(&service, b"db").err().unwrap();
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert!(e.to_string().contains("did not answer within"), "{e}");
    let _ = std::fs::remove_file(program);
}

#[test]
fn a_silent_key_service_does_not_hold_up_the_key_keeper() {
    let path = on_device("ks-keeper-silent");
    let program = silent_program("ks-keeper-silent");
    let keeper = KeyKeeper::new(&path).key_service(KeyCommand::new(&program));
    let h = vathidb::workers::spawn(keeper, Duration::from_secs(1));
    let report = h.reports.recv_timeout(Duration::from_secs(15)).unwrap();
    assert!(report.result.unwrap_err().contains("has not answered"));
    let t = Instant::now();
    h.stop();
    assert!(
        t.elapsed() < Duration::from_secs(10),
        "stop took {:?}",
        t.elapsed()
    );
    let _ = std::fs::remove_file(program);
}

#[test]
fn a_service_whose_answer_changes_is_refused_when_set_up() {
    use std::sync::atomic::{AtomicU8, Ordering};
    struct Changing(AtomicU8);
    impl KeyService for Changing {
        fn answer(&self, c: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
            let seed = self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new(
                vathidb::crypto::mac(&[seed; 32], c)?.to_vec(),
            ))
        }
    }
    let e = KeyFile::enrol_service(&Changing(AtomicU8::new(1)), b"db")
        .err()
        .unwrap();
    assert!(e.to_string().contains("different answer"), "{e}");
    assert!(KeyFile::enrol_service(&DEVICE, b"db").is_ok());
}
