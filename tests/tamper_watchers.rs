//! Keyless checks and watchers against edits made without the password: each test states what should hold.
#![cfg(unix)]
mod common;

use std::path::Path;
use std::process::Command;

use common::log::{edit_entries, nth_of, read_entries};
use common::{PASSWORD, open, tmp};
use serde_json::{Value, json};
use vathidb::Labels;
use vathidb::chain::{Body, Record};
use vathidb::signing::Identity;
use vathidb::store::{audit_file, database_salt};
use vathidb::workers::{SignerWatch, Verifier, Worker};

/// The Python verifier's first line, or None where python3 is missing.
fn python(path: &Path) -> Option<String> {
    let out = Command::new("python3")
        .arg("tools/verify/vathidb_verify.py")
        .arg(path)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// A record by `author` that follows the last record in the file, built without the password.
fn forged_record(path: &Path, author: &Identity, time: u64) -> Value {
    let audit = audit_file(path).unwrap();
    let salt = database_salt(path).unwrap();
    let prev = *audit.hashes.last().unwrap();
    let body = Body {
        ciphertext: "00".repeat(300),
        cipher: vathidb::crypto::LAYERED_SIV.into(),
        time: Some(time),
    };
    let id = audit.hashes.len() as u64;
    let r = Record::new_ed25519(author, Labels::Current, &salt, id, prev, body).with_pq(author);
    let mut v = serde_json::to_value(&r).unwrap();
    v["type"] = json!("record");
    v
}

/// A commit with a made-up tag and the right Merkle root over `hashes`.
fn forged_commit(hashes: &[[u8; 32]]) -> Value {
    let leaves: Vec<_> = hashes.iter().map(vathidb::merkle::leaf).collect();
    json!({"type": "commit", "tag": "ab".repeat(32), "root": hex::encode(vathidb::merkle::root(&leaves))})
}

/// The owner retires Pooja's signer because its key was stolen. Whoever holds that key and can
/// write the file appends records signed by it after the retirement.
fn retired_signer_writes_again(name: &str, edit: impl FnOnce(&mut Vec<Value>, usize)) {
    let path = tmp(name);
    let pooja = Identity::generate();
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    s.trust(&pooja.public()).unwrap();
    s.put(&owner, b"Pooja Gosika").unwrap();
    s.put(&pooja, b"Pooja").unwrap();
    s.retire_signer(&pooja.public_key()).unwrap();
    s.put(&owner, b"gosika").unwrap();
    let last_time = s.time_of(2).unwrap();
    drop(s);

    let mut verifier = Verifier::new(&path);
    let mut watch = SignerWatch::new(&path);
    println!("verifier before: {:?}", verifier.run());
    println!("signers before: {:?}", watch.run());

    // The thief's record, then a commit whose tag nobody without the password can check.
    let forged = forged_record(&path, &pooja, last_time + 1);
    edit_entries(&path, |e| {
        let at = nth_of(e, "signer_retired", 0);
        edit(e, at);
        e.push(forged);
    });
    let mut hashes = audit_file(&path).map(|a| a.hashes).unwrap_or_default();
    if hashes.len() == 3 {
        // Audit drops the uncommitted record, so add it from the file by hand.
        let entries = read_entries(&path);
        let r: Record = {
            let mut v = entries.last().unwrap().clone();
            v.as_object_mut().unwrap().remove("type");
            serde_json::from_value(v).unwrap()
        };
        hashes.push(r.hash());
    }
    edit_entries(&path, |e| e.push(forged_commit(&hashes)));

    let open_result = open(&path, PASSWORD)
        .map(|s| s.len())
        .map_err(|e| e.to_string());
    let audit = audit_file(&path)
        .map(|a| a.hashes.len())
        .map_err(|e| e.to_string());
    let v = verifier.run().map_err(|e| e.to_string());
    let w = watch.run().map_err(|e| e.to_string());
    let py = python(&path);
    println!("open: {open_result:?}");
    println!("audit: {audit:?}");
    println!("verifier after: {v:?}");
    println!("signers after: {w:?}");
    println!("python: {py:?}");
    assert!(
        open_result.is_err(),
        "control: open must refuse the forged commit"
    );
    let accepted_by: Vec<&str> = [
        ("audit", audit.is_ok()),
        ("verifier", v.is_ok()),
        ("signer watch", w.is_ok()),
        ("python", py.as_deref().is_some_and(|p| p.starts_with("ok"))),
    ]
    .iter()
    .filter(|(_, ok)| *ok)
    .map(|(n, _)| *n)
    .collect();
    // At least one of the watchers must notice that a retired signer signs again.
    assert!(
        !(v.is_ok() && w.is_ok()),
        "a record by a retired signer passes every keyless check: {accepted_by:?}"
    );
}

#[test]
fn a_retirement_moved_later_is_noticed_by_the_watchers() {
    retired_signer_writes_again("tw-retire-moved", |e, at| e[at]["until"] = json!(1000));
}

#[test]
fn a_retirement_removed_is_noticed_by_the_watchers() {
    retired_signer_writes_again("tw-retire-gone", |e, at| {
        e.remove(at);
        // Its commit would now seal nothing, so it goes too.
        assert_eq!(e[at]["type"], "commit");
        e.remove(at);
    });
}

/// The backup clerk, set to keep one backup, meets the file with a retirement moved later
/// and a retired signer's record after it.
#[test]
fn the_clerk_keeps_a_backup_that_opens_when_a_retired_signer_writes_again() {
    use vathidb::workers::Backup;
    let path = tmp("tw-clerk-retired");
    let dir = tmp("tw-clerk-retired-dir");
    let pooja = Identity::generate();
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    s.trust(&pooja.public()).unwrap();
    s.put(&owner, b"Pooja Gosika").unwrap();
    s.retire_signer(&pooja.public_key()).unwrap();
    s.put(&owner, b"gosika").unwrap();
    let t = s.time_of(1).unwrap();
    drop(s);
    let mut clerk = Backup::new(&path, &dir).keep(1);
    println!("clerk before: {:?}", clerk.run());
    let forged = forged_record(&path, &pooja, t + 1);
    let mut hashes = audit_file(&path).unwrap().hashes;
    let r: Record = {
        let mut v = forged.clone();
        v.as_object_mut().unwrap().remove("type");
        serde_json::from_value(v).unwrap()
    };
    hashes.push(r.hash());
    edit_entries(&path, |e| {
        let at = nth_of(e, "signer_retired", 0);
        e[at]["until"] = json!(1000);
        e.push(forged);
        e.push(forged_commit(&hashes));
    });
    println!("clerk after: {:?}", clerk.run());
    let backups = vathidb::workers::backups(&dir).unwrap();
    let opening: Vec<_> = backups
        .iter()
        .map(|b| {
            let copy = tmp("tw-clerk-try");
            std::fs::copy(b, &copy).unwrap();
            open(&copy, PASSWORD)
                .map(|s| s.len())
                .map_err(|e| e.to_string())
        })
        .collect();
    println!("backups left: {}, open: {opening:?}", backups.len());
    assert!(
        opening.iter().any(|o| o.is_ok()),
        "no backup that opens is left"
    );
}
