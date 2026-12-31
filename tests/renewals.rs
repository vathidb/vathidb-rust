//! Renewable proofs: the owner re-signs the Merkle root with the strongest keys.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;

#[test]
fn renewals_cover_the_records_so_far_and_survive_reopening() {
    let path = tmp("renew-ok");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let first = s.renew().unwrap();
    assert_eq!(first.count, 1);
    s.put(&pooja, b"Pooja again").unwrap();
    let second = s.renew().unwrap();
    assert_eq!(second.count, 2);
    assert_eq!(
        hex::decode(&second.slh_key).unwrap().len(),
        64,
        "SLH-DSA-SHA2-256s"
    );
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    let all = s.renewals().unwrap();
    assert_eq!(all.iter().map(|r| r.count).collect::<Vec<_>>(), [1, 2]);
}

#[test]
fn a_changed_renewal_is_refused() {
    let path = tmp("renew-tamper");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.renew().unwrap();
    let file = s.renewals_path();
    let text = std::fs::read_to_string(&file).unwrap();
    for (from, to) in [("\"count\":1", "\"count\":0"), ("\"time\":", "\"time\":1")] {
        std::fs::write(&file, text.replacen(from, to, 1)).unwrap();
        assert!(matches!(s.renewals(), Err(VathiDbError::Renewal)), "{from}");
    }
}

#[test]
fn a_renewal_from_another_database_is_refused() {
    let (a, b) = (tmp("renew-a"), tmp("renew-b"));
    let mut sa = open(&a, PASSWORD).unwrap();
    let pooja = sa.owner_identity();
    sa.put(&pooja, b"Pooja").unwrap();
    sa.renew().unwrap();
    let mut sb = open(&b, PASSWORD).unwrap();
    let pooja_b = sb.owner_identity();
    sb.put(&pooja_b, b"Pooja").unwrap();
    std::fs::copy(sa.renewals_path(), sb.renewals_path()).unwrap();
    assert!(matches!(sb.renewals(), Err(VathiDbError::Renewal)));
}

#[test]
fn renewals_still_check_after_a_key_rotation() {
    let path = tmp("renew-rotate");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.renew().unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    assert_eq!(s.renewals().unwrap().len(), 1);
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja again").unwrap();
    s.renew().unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    let counts: Vec<u64> = s.renewals().unwrap().iter().map(|r| r.count).collect();
    assert_eq!(counts, [1, 2]);
}

#[test]
fn programs_renewing_at_once_keep_each_others_renewals() {
    let path = tmp("renew-race");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    std::thread::scope(|t| {
        for _ in 0..3 {
            t.spawn(|| open(&path, PASSWORD).unwrap().renew().unwrap());
        }
    });
    assert_eq!(s.renewals().unwrap().len(), 3);
}
