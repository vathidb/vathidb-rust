//! Batch seals: one post-quantum signature per author per batch, checked on every open.

mod common;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, tmp};
use serde_json::Value;
use vathidb::signing::Identity;
use vathidb::{KdfParams, Store, VathiDbError};

fn of_type(path: &std::path::Path, kind: &str) -> Vec<Value> {
    read_entries(path)
        .into_iter()
        .filter(|e| e["type"] == kind)
        .collect()
}

/// A store whose owner and a second signer, Pooja's laptop, each write in one batch.
fn two_authors(name: &str, strict: bool) -> std::path::PathBuf {
    let path = tmp(name);
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .strict_signing(strict)
        .open(&path, PASSWORD)
        .unwrap();
    let (pooja, laptop) = (s.owner_identity(), Identity::generate());
    s.trust(&laptop.public()).unwrap();
    s.batch(|b| {
        for i in 0..4 {
            b.put(&pooja, format!("Pooja Gosika {i}").as_bytes())?;
        }
        b.put(&laptop, b"Pooja's laptop")?;
        b.put(&pooja, b"Pooja again")
    })
    .unwrap();
    path
}

#[test]
fn a_batch_carries_one_seal_per_author_instead_of_per_record_signatures() {
    let path = two_authors("seal-two", false);
    let records = of_type(&path, "record");
    assert_eq!(records.len(), 6);
    assert!(records.iter().all(|r| r.get("pq_signature").is_none()));
    let seals = of_type(&path, "seal");
    assert_eq!(seals.len(), 2);
    assert!(seals.iter().all(|s| s["last"] == 5));
    assert_eq!(seals[1]["first"], 4);
    let s = common::open(&path, PASSWORD).unwrap();
    s.verify().unwrap();
    assert_eq!(&*s.get(4).unwrap(), b"Pooja's laptop");
    vathidb::store::audit_file(&path).unwrap();
}

#[test]
fn strict_signing_keeps_every_record_signed() {
    let path = two_authors("seal-strict", true);
    assert!(of_type(&path, "seal").is_empty());
    let records = of_type(&path, "record");
    assert!(records.iter().all(|r| r.get("pq_signature").is_some()));
    common::open(&path, PASSWORD).unwrap().verify().unwrap();
}

fn refused(path: &std::path::Path) {
    let err = common::open(path, PASSWORD)
        .err()
        .expect("tampered batch opened");
    assert!(
        matches!(
            err,
            VathiDbError::BadSignature(_) | VathiDbError::BrokenChain(_) | VathiDbError::Corrupt(_)
        ),
        "{err}"
    );
    assert!(vathidb::store::audit_file(path).is_err());
}

#[test]
fn a_removed_seal_leaves_its_records_unsigned() {
    let path = two_authors("seal-removed", false);
    edit_entries(&path, |e| {
        e.retain(|e| e["type"] != "seal" || e["first"] != 4)
    });
    refused(&path);
}

#[test]
fn a_changed_seal_is_refused() {
    let path = two_authors("seal-changed", false);
    edit_entries(&path, |entries| {
        let seal = entries.iter_mut().find(|e| e["type"] == "seal").unwrap();
        let sig = seal["pq_signature"].as_str().unwrap().to_owned();
        let flipped = if sig.starts_with('0') { "1" } else { "0" };
        seal["pq_signature"] = Value::from(format!("{flipped}{}", &sig[1..]));
    });
    refused(&path);
}

#[test]
fn a_seal_moved_to_another_authors_records_is_refused() {
    let path = two_authors("seal-moved", false);
    edit_entries(&path, |entries| {
        let seals: Vec<usize> = (0..entries.len())
            .filter(|&i| entries[i]["type"] == "seal")
            .collect();
        let laptop = entries[seals[1]]["author"].clone();
        entries[seals[0]]["author"] = laptop;
    });
    refused(&path);
}

#[test]
fn a_batch_by_a_signer_with_slh_dsa_seals_with_both_keys() {
    let path = tmp("seal-slh");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.enable_slh(&pooja).unwrap();
    s.batch(|b| {
        b.put(&pooja, b"Pooja Gosika")?;
        b.put(&pooja, b"Pooja")
    })
    .unwrap();
    drop(s);
    let seals = of_type(&path, "seal");
    assert!(seals[0]["slh_signature"].is_string());
    assert!(
        of_type(&path, "record")
            .iter()
            .all(|r| r.get("slh_signature").is_none())
    );
    common::open(&path, PASSWORD).unwrap().verify().unwrap();
}
