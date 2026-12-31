//! Batches on old files, with grants, retired and upgraded signers, panics, and empty or failed batches.

mod common;

use std::path::Path;

use common::{PASSWORD, tmp};
use vathidb::signing::{Identity, Level};
use vathidb::store::audit_file;
use vathidb::{KdfParams, Store, VathiDbError};

fn pw(f: &str) -> &'static [u8] {
    if f == "v3.log" || f == "v4.log" {
        b"fixture-pw"
    } else {
        PASSWORD
    }
}

fn reopen_all(path: &Path, pw: &[u8]) -> Store {
    let s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .full_verify(true)
        .open(path, pw)
        .unwrap();
    s.verify().unwrap();
    audit_file(path).unwrap();
    s
}

#[test]
fn grants_and_refused_writes_mixed_in_a_batch() {
    let path = tmp("batchold-grants");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let (pooja, laptop) = (s.owner_identity(), Identity::generate());
    s.trust(&laptop.public()).unwrap();
    s.grant(&laptop.public_key(), &["notes"]).unwrap();
    s.batch(|b| {
        b.insert(&laptop, "notes", "a", b"{\"n\":1}")?;
        assert!(b.put(&laptop, b"plain").is_err());
        assert!(b.insert(&laptop, "people", "x", b"{}").is_err());
        b.insert(&pooja, "people", "Pooja", b"{}")?;
        b.update(&laptop, "notes", "a", b"{\"n\":2}")?;
        b.delete(&pooja, "people", "Pooja")?;
        Ok(())
    })
    .unwrap();
    drop(s);
    let s = reopen_all(&path, PASSWORD);
    assert_eq!(&*s.get_doc("notes", "a").unwrap(), b"{\"n\":2}");
    assert!(s.keys("people").is_empty());
}

#[test]
fn slh_owner_and_plain_signer_in_one_batch() {
    let path = tmp("batchold-slh");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let (pooja, laptop) = (s.owner_identity(), Identity::generate());
    s.trust(&laptop.public()).unwrap();
    s.enable_slh(&pooja).unwrap();
    s.batch(|b| {
        b.put(&laptop, b"laptop")?;
        b.put(&pooja, b"Pooja")?;
        b.put(&laptop, b"laptop again")
    })
    .unwrap();
    drop(s);
    reopen_all(&path, PASSWORD);
}

#[test]
fn upgraded_signer_old_identity_refused_new_one_seals() {
    let path = tmp("batchold-level");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let (pooja, laptop) = (s.owner_identity(), Identity::generate());
    s.trust(&laptop.public()).unwrap();
    let high = laptop.at_level(Level::High);
    s.upgrade_signer(&high).unwrap();
    s.batch(|b| {
        assert!(b.put(&laptop, b"weak").is_err());
        b.put(&high, b"strong")?;
        b.put(&pooja, b"Pooja")?;
        assert!(b.put(&laptop, b"weak again").is_err());
        b.put(&high, b"strong again")
    })
    .unwrap();
    drop(s);
    reopen_all(&path, PASSWORD);
}

#[test]
fn retired_signer_in_a_batch() {
    let path = tmp("batchold-retire");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let (pooja, laptop) = (s.owner_identity(), Identity::generate());
    s.trust(&laptop.public()).unwrap();
    s.batch(|b| b.put(&laptop, b"before")).unwrap();
    s.retire_signer(&laptop.public_key()).unwrap();
    s.batch(|b| {
        assert!(matches!(
            b.put(&laptop, b"after"),
            Err(VathiDbError::RetiredSigner(_))
        ));
        b.put(&pooja, b"Pooja")
    })
    .unwrap();
    drop(s);
    reopen_all(&path, PASSWORD);
}

#[test]
fn old_file_failed_batch_then_batch() {
    for f in ["v3.log", "v4.log", "v5.log", "v6.log"] {
        let path = tmp(&format!("batchold-old-{f}"));
        std::fs::copy(format!("tests/fixtures/{f}"), &path).unwrap();
        let mut s = Store::options().open(&path, pw(f)).unwrap();
        let pooja = s.owner_identity();
        let n = s.len();
        let r = s.batch(|b| {
            b.put(&pooja, b"lost")?;
            Err::<(), _>(VathiDbError::Conflict)
        });
        assert!(r.is_err());
        let pooja2 = s.owner_identity();
        s.batch(|b| {
            b.put(&pooja2, b"Pooja")?;
            b.insert(&pooja2, "people", "Pooja", b"{}")
        })
        .unwrap();
        drop(s);
        let s = Store::options()
            .full_verify(true)
            .open(&path, pw(f))
            .unwrap();
        s.verify().unwrap();
        audit_file(&path).unwrap();
        assert_eq!(s.len(), n + 2, "{f}");
        let _ = pooja;
    }
}

#[test]
fn old_file_batch_with_identity_taken_before() {
    for f in ["v3.log", "v4.log", "v5.log", "v6.log"] {
        let path = tmp(&format!("batchold-oldid-{f}"));
        std::fs::copy(format!("tests/fixtures/{f}"), &path).unwrap();
        let mut s = Store::options().open(&path, pw(f)).unwrap();
        let pooja = s.owner_identity();
        let r = s.batch(|b| b.put(&pooja, b"Pooja"));
        let r2 = s.put(&pooja, b"Pooja single");
        drop(s);
        let s = Store::options()
            .full_verify(true)
            .open(&path, pw(f))
            .unwrap();
        s.verify().unwrap();
        eprintln!("{f}: batch {:?}, single {:?}, len {}", r, r2, s.len());
    }
}

#[test]
fn panic_then_rotation_then_batches() {
    let path = tmp("batchold-panic-rot");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let (pooja, laptop) = (s.owner_identity(), Identity::generate());
    s.trust(&laptop.public()).unwrap();
    let p = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = s.batch(|b| {
            b.insert(&laptop, "c", "k", b"{}")?;
            b.put(&pooja, b"x")?;
            panic!("Pooja's closure");
            #[allow(unreachable_code)]
            Ok(())
        });
    }));
    assert!(p.is_err());
    assert_eq!(s.len(), 0);
    assert!(s.keys("c").is_empty());
    s.batch(|b| b.insert(&laptop, "c", "k", b"{}")).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let owner2 = s.owner_identity();
    s.batch(|b| {
        b.put(&owner2, b"new owner")?;
        b.update(&laptop, "c", "k", b"{\"v\":1}")?;
        b.put(&laptop, b"laptop")
    })
    .unwrap();
    s.change_password(b"Pooja Gosika new pw 123!").unwrap();
    s.batch(|b| b.put(&owner2, b"after pw")).unwrap();
    drop(s);
    let s = reopen_all(&path, b"Pooja Gosika new pw 123!");
    assert_eq!(s.len(), 5);
}

#[test]
fn compressed_store_reads_inside_batch() {
    let path = tmp("batchold-compress");
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .compress(true)
        .open(&path, PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    for i in 0..50 {
        s.insert(
            &pooja,
            "c",
            &format!("k{i}"),
            b"{\"a\":\"aaaaaaaaaaaaaaaaaaaa\"}",
        )
        .unwrap();
    }
    drop(s);
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .compress(true)
        .open(&path, PASSWORD)
        .unwrap();
    s.batch(|b| {
        assert_eq!(&*b.get_doc("c", "k3")?, b"{\"a\":\"aaaaaaaaaaaaaaaaaaaa\"}");
        b.update(&pooja, "c", "k3", b"{\"a\":1}")?;
        assert_eq!(&*b.get_doc("c", "k3")?, b"{\"a\":1}");
        b.delete(&pooja, "c", "k4")?;
        assert!(b.get_doc("c", "k4").is_err());
        b.insert(&pooja, "c", "k4", b"{\"a\":2}")?;
        assert_eq!(&*b.get_doc("c", "k4")?, b"{\"a\":2}");
        Ok(())
    })
    .unwrap();
    assert_eq!(&*s.get_doc("c", "k4").unwrap(), b"{\"a\":2}");
    drop(s);
    let s = reopen_all(&path, PASSWORD);
    assert_eq!(&*s.get_doc("c", "k3").unwrap(), b"{\"a\":1}");
}

#[test]
fn other_handle_writes_during_batch() {
    let path = tmp("batchold-two");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"zero").unwrap();
    let mut t = common::open(&path, PASSWORD).unwrap();
    let r = s.batch(|b| {
        b.insert(&pooja, "c", "k", b"{}")?;
        t.put(&pooja, b"from the other handle").unwrap();
        Ok(())
    });
    assert!(matches!(r, Err(VathiDbError::Conflict)), "{r:?}");
    assert!(s.keys("c").is_empty());
    assert_eq!(s.len(), 1);
    drop((s, t));
    let s = reopen_all(&path, PASSWORD);
    assert_eq!(s.len(), 2);
}

#[test]
fn checkpoint_due_during_batch() {
    let path = tmp("batchold-ckpt");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.batch(|b| {
        for i in 0..1100 {
            b.insert(&pooja, "c", &format!("k{i}"), b"{}")?;
        }
        Ok(())
    })
    .unwrap();
    let r = s.batch(|b| {
        for i in 1100..2300 {
            b.insert(&pooja, "c", &format!("k{i}"), b"{}")?;
        }
        Err::<(), _>(VathiDbError::Conflict)
    });
    assert!(r.is_err());
    s.put(&pooja, b"single").unwrap();
    drop(s);
    let s = reopen_all(&path, PASSWORD);
    assert_eq!(s.len(), 1101);
    assert_eq!(s.keys("c").len(), 1100);
}
