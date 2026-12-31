//! k-of-n owner signing seen without the password: the audit and the Python verifier refuse an
//! admin change whose council approval was taken out or forged.
#![cfg(unix)]
mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, open, tmp};
use serde_json::Value;
use vathidb::VathiDbError;
use vathidb::signing::Identity;
use vathidb::store::{Approval, Member, Store, audit_file, council_sign, database_salt};

/// The Python verifier's first line, or None where python3 is missing.
fn python(path: &Path) -> Option<String> {
    let out = Command::new("python3")
        .arg("tools/verify/vathidb_verify.py")
        .arg(path)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Have members 0 and 1 approve what `change` names, then make it.
fn approved<T>(
    s: &mut Store,
    path: &Path,
    ids: &[Identity],
    change: impl Fn(&mut Store) -> Result<T, VathiDbError>,
) {
    let Err(VathiDbError::ApprovalNeeded(action)) = change(s) else {
        panic!("expected a council refusal");
    };
    let salt = database_salt(path).unwrap();
    let signatures = (0..2u32)
        .map(|i| council_sign(&ids[i as usize], i, &salt, &action))
        .collect();
    s.approve(Approval { action, signatures }).unwrap();
    change(s).unwrap();
}

/// A database with a 2-of-3 council that approved a new signer, a grant and a rotation.
fn governed(name: &str) -> PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja Gosika").unwrap();
    let ids: Vec<Identity> = (1..=3u8).map(|i| Identity::from_bytes(&[i; 32])).collect();
    s.set_council(ids.iter().map(Member::of).collect(), 2)
        .unwrap();
    let pooja = Identity::from_bytes(&[9; 32]);
    approved(&mut s, &path, &ids, |s| s.trust(&pooja.public()));
    approved(&mut s, &path, &ids, |s| {
        s.grant(&pooja.public_key(), &["people"])
    });
    let action = s.rotation_request().unwrap();
    let salt = database_salt(&path).unwrap();
    let signatures = vec![
        council_sign(&ids[1], 1, &salt, &action),
        council_sign(&ids[2], 2, &salt, &action),
    ];
    s.approve(Approval { action, signatures }).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Gosika").unwrap();
    path
}

#[test]
fn a_governed_database_passes_every_checker() {
    let path = governed("council-keyless-ok");
    audit_file(&path).unwrap();
    open(&path, PASSWORD).unwrap();
    if let Some(py) = python(&path) {
        assert!(py.starts_with("ok"), "{py}");
    }
}

/// A change made to the entries without the password.
type Edit = fn(&mut Vec<Value>);

#[test]
fn a_missing_or_forged_approval_is_refused_without_the_password() {
    let edits: [(&str, Edit); 3] = [
        ("approval taken out", |e| {
            let at = nth_of(e, "approval", 1);
            e.remove(at);
        }),
        ("signature forged", |e| {
            let at = nth_of(e, "approval", 0);
            let sigs = e[at]["signatures"].as_str().unwrap().replace(":", ":00");
            e[at]["signatures"] = Value::String(sigs.replacen(":00", ":", 1));
        }),
        ("council taken out", |e| {
            let at = nth_of(e, "council", 0);
            e.remove(at);
        }),
    ];
    for (what, edit) in edits {
        let path = governed(&format!("council-keyless-{}", what.replace(' ', "-")));
        edit_entries(&path, edit);
        assert!(open(&path, PASSWORD).is_err(), "{what}: open accepted it");
        // Taking the council out leaves a plain, consistent file: only its tag, under the key, tells.
        if what == "council taken out" {
            continue;
        }
        assert!(audit_file(&path).is_err(), "{what}: the audit accepted it");
        if let Some(py) = python(&path) {
            assert!(!py.starts_with("ok"), "{what}: python said {py}");
        }
    }
}
