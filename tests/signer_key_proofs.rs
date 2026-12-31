//! A signer moves to a stronger ML-DSA key only with proof, signed by both keys, that it holds
//! them, so a password holder can't give a signer a key of his own.

mod common;

use std::path::Path;

use common::{PASSWORD, tmp};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use vathidb::chain::Record;
use vathidb::signing::{Identity, Level, PublicSigner};
use vathidb::store::audit_file;
use vathidb::workers::{SignerWatch, Worker};
use vathidb::{Labels, VathiDbError, merkle};

const POOJA_SEED: [u8; 32] = [7; 32];
const GOSIKA_SEED: [u8; 32] = [9; 32];

fn pooja(level: Level) -> Identity {
    Identity::with_level(&POOJA_SEED, Labels::Current, level)
}

/// Append a record by Pooja: Ed25519 from her seed (standing in for a broken Ed25519 key), and
/// an ML-DSA signature by `pq_signer`. A commit with the right Merkle root follows it.
fn forge_pooja_record(path: &Path, pq_signer: &Identity) {
    let audit = audit_file(path).unwrap();
    let mut entries = common::log::read_entries(path);
    let last = entries
        .iter()
        .rev()
        .find(|e| e["type"] == "record")
        .unwrap()
        .clone();
    let mut r = Record {
        id: audit.hashes.len() as u64,
        prev_hash: hex::encode(audit.hashes.last().unwrap()),
        ciphertext: "00".repeat(64),
        author: hex::encode(pooja(Level::Standard).public_key()),
        signature: String::new(),
        pq_signature: None,
        slh_signature: None,
        db: last["db"].as_str().map(str::to_owned),
        labels: last["labels"].as_str().map(str::to_owned),
        cipher: last["cipher"].as_str().map(str::to_owned),
        time: Some(last["time"].as_u64().unwrap() + 1),
        kept_hash: None,
        kept_at: None,
    };
    let msg = r.signed_message();
    r.signature = hex::encode(SigningKey::from_bytes(&POOJA_SEED).sign(&msg).to_bytes());
    r.pq_signature = Some(hex::encode(pq_signer.sign_pq(&msg, &r.context())));
    let mut hashes = audit.hashes.clone();
    hashes.push(r.hash());
    let leaves: Vec<_> = hashes.iter().map(merkle::leaf).collect();
    let mut rv = serde_json::to_value(&r).unwrap();
    rv["type"] = json!("record");
    let tag = entries
        .iter()
        .rev()
        .find(|e| e["type"] == "commit")
        .unwrap()["tag"]
        .clone();
    entries.push(rv);
    entries.push(json!({"type": "commit", "tag": tag, "root": hex::encode(merkle::root(&leaves))}));
    common::log::write_entries(path, &entries);
}

/// The owner trusts Pooja at the standard level and Pooja writes one record.
fn pooja_trusted(name: &str) -> std::path::PathBuf {
    let path = tmp(name);
    let mut s = common::open(&path, PASSWORD).unwrap();
    let p = pooja(Level::Standard);
    s.trust(&p.public()).unwrap();
    s.put(&p, b"Pooja Gosika").unwrap();
    path
}

#[test]
fn a_stronger_key_for_another_signer_needs_proof_that_she_holds_it() {
    // Control: a record whose ML-DSA signature is not Pooja's is refused.
    let control = pooja_trusted("keyproof-forge-control");
    let gosika = Identity::with_level(&GOSIKA_SEED, Labels::Current, Level::High);
    forge_pooja_record(&control, &gosika);
    let refused = audit_file(&control).err();
    println!("control audit: {refused:?}");
    assert!(matches!(refused, Some(VathiDbError::BadSignature(_))));

    let path = pooja_trusted("keyproof-forge");
    let mut watch = SignerWatch::new(&path);
    watch.run().unwrap();
    // A password holder registers his own ML-DSA-87 key as Pooja's, with no proof from Pooja.
    let mut s = common::open(&path, PASSWORD).unwrap();
    let swapped = PublicSigner {
        ed25519: pooja(Level::Standard).public_key(),
        ml_dsa: gosika.public().ml_dsa,
    };
    let trusted = s.trust(&swapped);
    let level = s.signer_level(&swapped.ed25519);
    let real = s.put(&pooja(Level::High), b"real Pooja");
    drop(s);
    let watched = watch.run();
    forge_pooja_record(&path, &gosika);
    let audit = audit_file(&path).map(|a| a.hashes.len());
    println!(
        "trust(gosika's key as Pooja's): {trusted:?}, level now {level:?}, real Pooja's \
         high write: {real:?}, signer watch: {watched:?}, audit of the forged record: {audit:?}"
    );
    assert!(
        trusted.is_err() || audit.is_err(),
        "a key nobody proved Pooja holds now verifies records in her name"
    );
}

#[test]
fn raising_a_signer_with_trust_keeps_its_slh_key_at_the_same_level() {
    let path = tmp("keyproof-trust-slh");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let low = pooja(Level::Standard);
    s.trust(&low.public()).unwrap();
    s.add_slh_key(&low.public_key(), &low.slh_public_key())
        .unwrap();
    s.put(&low, b"Pooja standard").unwrap();
    let high = pooja(Level::High);
    let trusted = s.trust(&high.public());
    let put_high = s.put(&high, b"Pooja high");
    let put_low = s.put(&low, b"Pooja standard again");
    println!("trust(high): {trusted:?}, put(high): {put_high:?}, put(standard): {put_low:?}");
    assert!(
        trusted.is_err() || put_high.is_ok(),
        "the signer can write at neither level"
    );
}

/// A stronger key written straight into the log, with no proof, is refused by open and audit.
#[test]
fn a_raised_key_written_without_proof_is_refused_on_open() {
    let path = pooja_trusted("keyproof-raw");
    let gosika = Identity::with_level(&GOSIKA_SEED, Labels::Current, Level::High);
    common::log::edit_entries(&path, |entries| {
        let tag = entries
            .iter()
            .rev()
            .find(|e| e["type"] == "commit")
            .unwrap()
            .clone();
        let records = entries.iter().filter(|e| e["type"] == "record").count();
        entries.push(json!({
            "type": "pq_signer",
            "public_key": hex::encode(pooja(Level::Standard).public_key()),
            "ml_dsa": hex::encode(gosika.public().ml_dsa),
            "since": records,
        }));
        entries.push(tag);
    });
    assert!(audit_file(&path).is_err());
    assert!(common::open(&path, PASSWORD).is_err());
}

/// Pooja makes the proof herself; the owner registers it, and it survives a full rewrite.
#[test]
fn a_signers_own_proof_moves_it_up_and_survives_a_rewrite() {
    let path = pooja_trusted("keyproof-ok");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let high = pooja(Level::High);
    let raise = vathidb::store::KeyRaise::by(&high, Level::Standard, s.salt());
    s.trust_raised(&raise).unwrap();
    s.put(&high, b"Pooja at the high level").unwrap();
    assert!(s.put(&pooja(Level::Standard), b"Pooja standard").is_err());
    // A proof by someone else's key, or for another database, is refused.
    let gosika = Identity::with_level(&GOSIKA_SEED, Labels::Current, Level::High);
    let forged = vathidb::store::KeyRaise::by(&gosika, Level::Standard, s.salt());
    assert!(s.trust_raised(&forged).is_err());
    s.change_password(b"a new password for Pooja Gosika")
        .unwrap();
    drop(s);
    let s = common::open(&path, b"a new password for Pooja Gosika").unwrap();
    assert_eq!(s.signer_level(&high.public_key()), Some(Level::High));
    assert_eq!(audit_file(&path).unwrap().hashes.len(), 2);
}

/// `upgrade_signer` writes the proof itself.
#[test]
fn upgrade_signer_writes_its_proof() {
    let path = pooja_trusted("keyproof-upgrade");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.upgrade_signer(&pooja(Level::High)).unwrap();
    s.put(&pooja(Level::High), b"Pooja Gosika, high").unwrap();
    drop(s);
    let kinds: Vec<String> = common::log::read_entries(&path)
        .iter()
        .map(|e| e["type"].as_str().unwrap().to_owned())
        .collect();
    let at = kinds.iter().position(|k| k == "key_raise").unwrap();
    assert_eq!(kinds[at + 1], "pq_signer");
    assert!(common::open(&path, PASSWORD).is_ok());
}

/// A key_raise must come right before its key in the file, for open, the audit and the Python verifier alike.
#[test]
fn a_key_raise_with_anything_between_it_and_its_key_is_refused_everywhere() {
    let path = pooja_trusted("keyproof-order");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.upgrade_signer(&pooja(Level::High)).unwrap();
    s.put(&pooja(Level::High), b"Pooja Gosika, high").unwrap();
    drop(s);
    common::log::edit_entries(&path, |e| {
        let at = e.iter().position(|x| x["type"] == "key_raise").unwrap();
        let commit = (at..e.len()).find(|&i| e[i]["type"] == "commit").unwrap();
        let record = (commit..e.len())
            .find(|&i| e[i]["type"] == "record")
            .unwrap();
        // One commit now holds the proof, a record, then the key.
        let r = e.remove(record);
        e.remove(commit);
        e.insert(at + 1, r);
    });
    assert!(common::open(&path, PASSWORD).is_err());
    assert!(audit_file(&path).is_err());
    let out = std::process::Command::new("python3")
        .args(["tools/verify/vathidb_verify.py".as_ref(), path.as_os_str()])
        .output();
    if let Ok(out) = out {
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(!said.starts_with("ok"), "python said {said}");
    }
}
