//! The Python verifier in tools/verify checks files written by this crate, and catches tampering.

mod common;

use std::path::Path;
use std::process::Command;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, open, tmp};
use serde_json::json;
use vathidb::signing::Identity;

/// The verifier's exit code and first line, or None where python3 is missing.
fn check(path: &Path) -> Option<(i32, String)> {
    let out = Command::new("python3")
        .arg("tools/verify/vathidb_verify.py")
        .arg(path)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Some((out.status.code().unwrap_or(-1), text))
}

/// A database with single writes, a batch and a document.
fn database(name: &str) -> std::path::PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let limited = Identity::generate();
    s.trust(&limited.public()).unwrap();
    s.grant(&limited.public_key(), &["people"]).unwrap();
    s.batch(|b| {
        for i in 0..3 {
            b.put(&pooja, format!("Pooja {i}").as_bytes())?;
        }
        Ok(())
    })
    .unwrap();
    s.insert(&pooja, "people", "pooja", br#"{"name":"Pooja Gosika"}"#)
        .unwrap();
    path
}

#[test]
fn files_written_by_vathidb_pass() {
    let path = database("verifier-ok");
    let Some((code, text)) = check(&path) else {
        return;
    };
    assert_eq!(code, 0, "{text}");
    assert!(text.starts_with("ok: 5 records"), "{text}");
}

#[test]
fn a_file_with_a_member_slot_passes() {
    let path = database("verifier-member");
    // A member slot carries an extra field the verifier must read.
    open(&path, PASSWORD)
        .unwrap()
        .add_member(&vathidb::crypto::MemberKey::generate().public())
        .unwrap();
    let Some((code, text)) = check(&path) else {
        return;
    };
    assert_eq!(code, 0, "{text}");
}

#[test]
fn tampering_is_caught() {
    type Attack = fn(&mut Vec<serde_json::Value>);
    let attacks: [(&str, Attack); 9] = [
        ("ciphertext", |e| {
            let i = nth_of(e, "record", 1);
            let ct = e[i]["ciphertext"].as_str().unwrap().to_owned();
            let flipped = if ct.starts_with('0') { "1" } else { "0" };
            e[i]["ciphertext"] = json!(format!("{flipped}{}", &ct[1..]));
        }),
        ("removed record", |e| drop(e.remove(nth_of(e, "record", 0)))),
        ("untrusted author", |e| {
            drop(e.remove(nth_of(e, "signer", 0)))
        }),
        ("wrong root", |e| {
            let i = nth_of(e, "commit", 1);
            e[i]["root"] = json!("00".repeat(32));
        }),
        ("other version", |e| e[0]["version"] = json!(7)),
        ("other database", |e| {
            let i = nth_of(e, "record", 0);
            e[i]["db"] = json!("ab".repeat(16));
        }),
        ("other name", |e| {
            let i = nth_of(e, "record", 0);
            e[i]["labels"] = json!("toshi");
        }),
        ("empty commit", |e| {
            let i = nth_of(e, "commit", 1);
            let commit = e[i].clone();
            e.insert(i + 1, commit);
        }),
        ("second init", |e| {
            let init = e[0].clone();
            e.insert(1, init);
        }),
    ];
    for (name, attack) in attacks {
        let path = database(&format!("verifier-{}", name.replace(' ', "-")));
        edit_entries(&path, attack);
        let Some((code, text)) = check(&path) else {
            return;
        };
        assert_eq!(code, 1, "{name}: {text}");
        assert!(text.starts_with("FAILED"), "{name}: {text}");
    }
}
