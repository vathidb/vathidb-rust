//! The Python verifier and the key keeper against edits made without the password.
#![cfg(unix)]
mod common;

use std::path::Path;
use std::process::Command;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, open, tmp};
use serde_json::{Value, json};
use vathidb::signing::Identity;
use vathidb::store::audit_file;
use vathidb::workers::Worker;

/// The Python verifier's first line, or None where python3 is missing.
fn python(path: &Path) -> Option<String> {
    let out = Command::new("python3")
        .arg("tools/verify/vathidb_verify.py")
        .arg(path)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// A database with a rotation, a limited signer and a retired one; every record by the owner.
fn rich(name: &str) -> std::path::PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.grant(&pooja.public_key(), &["people"]).unwrap();
    s.put(&owner, b"Pooja Gosika").unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let owner = s.owner_identity();
    s.put(&owner, b"gosika").unwrap();
    let gone = Identity::generate();
    s.trust(&gone.public()).unwrap();
    s.retire_signer(&gone.public_key()).unwrap();
    s.put(&owner, b"Pooja").unwrap();
    path
}

/// Each change the Rust audit refuses without any key. The Python verifier, the second
/// opinion, must refuse it too.
#[test]
fn python_refuses_what_the_keyless_audit_refuses() {
    type Edit = fn(&mut Vec<Value>);
    let cases: Vec<(&str, Edit)> = vec![
        ("every key slot removed", |e| {
            e.retain(|x| x["type"] != "key_slot")
        }),
        ("a key epoch past the last record", |e| {
            let i = nth_of(e, "key_epoch", 0);
            e[i]["since"] = json!(1000);
        }),
        ("an ML-DSA key cut short", |e| {
            let i = nth_of(e, "pq_signer", 1);
            let k = e[i]["ml_dsa"].as_str().unwrap()[..200].to_owned();
            e[i]["ml_dsa"] = json!(k);
        }),
        ("a weaker ML-DSA key added after a stronger one", |e| {
            let i = nth_of(e, "pq_signer", 1);
            let mut weak = e[i].clone();
            let owner = nth_of(e, "pq_signer", 0);
            weak["public_key"] = e[owner]["public_key"].clone();
            weak["since"] = json!(1000);
            e.insert(i + 1, weak);
        }),
        ("Argon2id memory set to 1 KiB", |e| {
            e[0]["kdf"]["memory_kib"] = json!(1)
        }),
        ("a signer key of 31 bytes", |e| {
            let i = nth_of(e, "signer", 1);
            e.insert(
                i + 1,
                json!({"type": "signer", "public_key": "ab".repeat(31)}),
            );
        }),
        ("a grant naming no collection", |e| {
            let i = nth_of(e, "grant", 0);
            e[i]["collections"] = json!("");
        }),
        ("an SLH-DSA key added for the owner from record 0", |e| {
            let i = nth_of(e, "pq_signer", 0);
            let owner = e[i]["public_key"].clone();
            e.insert(i + 1, json!({"type": "slh_signer", "public_key": owner, "slh": "cd".repeat(32), "since": 0}));
        }),
    ];
    let mut missed = Vec::new();
    for (what, edit) in cases {
        let path = rich(&format!("tw-py-{}", what.len()));
        edit_entries(&path, edit);
        let audit = audit_file(&path)
            .map(|a| a.hashes.len())
            .map_err(|e| e.to_string());
        let py = python(&path).unwrap_or_default();
        println!("{what}: audit {audit:?}; python {py}");
        if audit.is_err() && py.starts_with("ok") {
            missed.push(what);
        }
    }
    assert!(
        missed.is_empty(),
        "python says ok to what the audit refuses: {missed:?}"
    );
}

/// Someone changes the password slot's Argon2id settings (stronger, so no minimum is broken).
/// The password no longer opens the database; the key keeper must say the slots changed.
#[test]
fn the_key_keeper_notices_a_changed_slot_setting() {
    use vathidb::workers::KeyKeeper;
    let path = common::two_records("tw-keeper-kdf");
    let mut s = open(&path, PASSWORD).unwrap();
    s.add_recovery_key().unwrap();
    drop(s);
    let mut keeper = KeyKeeper::new(&path).min_kdf(vathidb::KdfParams::MINIMUM);
    println!("keeper before: {:?}", keeper.run());
    edit_entries(&path, |e| {
        for x in e
            .iter_mut()
            .filter(|x| x["type"] == "key_slot" && x["kind"] == "password")
        {
            x["kdf"]["iterations"] = json!(x["kdf"]["iterations"].as_u64().unwrap() + 1);
        }
    });
    let o = open(&path, PASSWORD)
        .map(|s| s.len())
        .map_err(|e| e.to_string());
    let k = keeper.run().map_err(|e| e.to_string());
    println!("open: {o:?}; keeper after: {k:?}");
    assert!(o.is_err(), "control: the changed slot no longer opens");
    assert!(
        k.as_ref()
            .err()
            .or(k.as_ref().ok())
            .unwrap()
            .contains("key slots changed"),
        "the key keeper did not notice: {k:?}"
    );
}

/// A memory file from before the keeper kept whole slots is still read, and compared by kind,
/// salt and wrapped secret.
#[test]
fn the_key_keeper_reads_its_older_memory_files() {
    use vathidb::workers::KeyKeeper;
    let path = tmp("tw-keeper-old-memory");
    let memory = tmp("tw-keeper-old-memory-file");
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja Gosika").unwrap();
    s.add_recovery_key().unwrap();
    drop(s);
    let old: Vec<Value> = audit_file(&path)
        .unwrap()
        .slots
        .iter()
        .map(|s| json!([s.kind, s.salt, s.wrapped]))
        .collect();
    std::fs::write(&memory, serde_json::to_vec(&old).unwrap()).unwrap();
    let mut keeper = KeyKeeper::new(&path)
        .min_kdf(vathidb::KdfParams::MINIMUM)
        .remember(&memory);
    assert_eq!(
        keeper.run().unwrap(),
        format!("ok: {} key slot(s), recovery key present", old.len())
    );
}
