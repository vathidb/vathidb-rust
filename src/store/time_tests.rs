use super::*;
use crate::chain::{Body, GENESIS};
use crate::signing::Identity;
use crate::{KdfParams, Labels};

/// A record with this time and layout; `check` reads nothing else.
fn rec(id: u64, time: Option<u64>, db: bool, cipher: bool) -> Arc<Record> {
    let body = Body {
        ciphertext: "00".into(),
        cipher: crate::crypto::LAYERED_SIV.into(),
        time,
    };
    let mut r = Record::new_ed25519(
        &Identity::generate(),
        Labels::Current,
        &[3; 16],
        id,
        GENESIS,
        body,
    );
    r.db = r.db.filter(|_| db);
    r.cipher = r.cipher.filter(|_| cipher);
    Arc::new(r)
}

#[test]
fn the_clock_and_the_margin_are_real_numbers() {
    assert_eq!(MAX_AHEAD_MS, 600_000);
    let now = now_ms();
    assert!(
        now > 1_700_000_000_000 && now < 100_000_000_000_000,
        "{now}"
    );
}

#[test]
fn times_may_repeat_but_never_go_back() {
    let ok = |rs: &[Arc<Record>]| check(rs, 0).is_ok();
    assert!(ok(&[
        rec(0, Some(5), true, true),
        rec(1, Some(5), true, true)
    ]));
    assert!(ok(&[
        rec(0, Some(5), true, true),
        rec(1, Some(6), true, true)
    ]));
    assert!(!ok(&[
        rec(0, Some(6), true, true),
        rec(1, Some(5), true, true)
    ]));
    assert!(!ok(&[
        rec(0, Some(6), true, true),
        rec(1, None, true, true)
    ]));
    let owned: Vec<Record> = [rec(0, Some(6), true, true), rec(1, Some(5), true, true)]
        .iter()
        .map(|r| (**r).clone())
        .collect();
    assert!(check_times(&owned).is_err());
    assert!(check_times(&owned[..1]).is_ok());
}

#[test]
fn a_newer_layout_is_never_followed_by_an_older_one() {
    let ok = |rs: &[Arc<Record>]| check(rs, 0).is_ok();
    assert!(!ok(&[rec(0, None, true, true), rec(1, None, false, false)]));
    assert!(ok(&[rec(0, None, false, false), rec(1, None, true, true)]));
    assert!(
        !ok(&[rec(0, Some(1), true, false)]),
        "a time needs a signed cipher"
    );
    assert!(
        !ok(&[rec(0, Some(1), false, true)]),
        "a time needs a signed database"
    );
    assert!(ok(&[rec(0, Some(1), true, true)]));
}

#[test]
fn records_are_found_by_the_times_they_were_written() {
    let path = std::env::temp_dir().join(format!("vathidb-time-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    // A fresh password each run; the test never opens the file again.
    let password = hex::encode(crate::crypto::random_bytes::<24>());
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .open(&path, password.as_bytes())
        .unwrap();
    let pooja = s.owner_identity();
    let start = s.len() as u64;
    for _ in 0..3 {
        s.put(&pooja, b"Pooja").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
    }
    let t: Vec<u64> = (start..start + 3).map(|i| s.time_of(i).unwrap()).collect();
    assert!(
        t[0] > 1_700_000_000_000 && t[0] < t[1] && t[1] < t[2],
        "{t:?}"
    );
    assert!(s.next_time().unwrap() >= t[2]);
    assert_eq!(s.time_of(start + 3), None);
    assert_eq!(s.between(t[1], u64::MAX), start + 1..start + 3);
    assert_eq!(s.between(t[0], t[2]), start..start + 2);
    assert_eq!(s.between(t[2] + 1, u64::MAX), start + 3..start + 3);
    let _ = std::fs::remove_file(&path);
}
