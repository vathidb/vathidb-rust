//! Open, the keyless audit and the Python verifier give the same answer on the same bytes.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::log::{edit_entries, nth_of, read_entries};
use common::{PASSWORD, open, tmp};
use serde_json::{Value, json};
use vathidb::signing::Identity;
use vathidb::store::audit_file;

/// "ok" or the first error, for each reader: open, audit, python.
fn verdicts(path: &Path) -> [String; 3] {
    let o = match open(path, PASSWORD) {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("ERR {e}"),
    };
    let a = match audit_file(path) {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("ERR {e}"),
    };
    let out = Command::new("python3")
        .arg("tools/verify/vathidb_verify.py")
        .arg(path)
        .output()
        .expect("python3");
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let p = if out.status.success() {
        "ok".to_string()
    } else {
        format!("ERR {text}")
    };
    [o, a, p]
}

fn agree(v: &[String; 3]) -> bool {
    v.iter().all(|x| x == "ok") || v.iter().all(|x| x != "ok")
}

/// Pooja's database: a second signer gosika that wrote and was retired, a limited signer with a
/// grant, SLH-DSA on for the owner, a batch, and a key rotation.
fn rich(name: &str) -> PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let gosika = Identity::generate();
    s.trust(&gosika.public()).unwrap();
    s.put(&gosika, b"gosika 1").unwrap();
    s.put(&gosika, b"gosika 2").unwrap();
    s.retire_signer(&gosika.public_key()).unwrap();
    let limited = Identity::generate();
    s.trust(&limited.public()).unwrap();
    s.grant(&limited.public_key(), &["people"]).unwrap();
    s.enable_slh(&pooja).unwrap();
    s.batch(|b| {
        for i in 0..3 {
            b.put(&pooja, format!("Pooja {i}").as_bytes())?;
        }
        Ok(())
    })
    .unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"after rotation").unwrap();
    path
}

type Change = fn(&mut Vec<Value>);

fn run(group: &str, base: fn(&str) -> PathBuf, cases: &[(&str, Change)]) -> Vec<String> {
    let control = base(&format!("agree-{group}-control"));
    let v = verdicts(&control);
    assert!(v.iter().all(|x| x == "ok"), "control: {v:?}");
    let mut bad = Vec::new();
    for (name, change) in cases {
        let path = base(&format!("agree-{group}-{}", name.replace(' ', "-")));
        edit_entries(&path, change);
        let v = verdicts(&path);
        println!(
            "{name}:\n  open:   {}\n  audit:  {}\n  python: {}",
            v[0], v[1], v[2]
        );
        if !agree(&v) {
            bad.push(format!("{name}: {v:?}"));
        }
    }
    bad
}

#[test]
fn the_three_readers_agree_on_changes_that_need_no_key() {
    let cases: &[(&str, Change)] = &[
        ("retirement moved before the signer's records", |e| {
            let i = nth_of(e, "signer_retired", 0);
            e[i]["until"] = json!(1);
        }),
        ("every key slot removed", |e| {
            e.retain(|x| x["type"] != "key_slot")
        }),
        ("unsafe argon2id settings", |e| {
            e[0]["kdf"]["memory_kib"] = json!(u32::MAX)
        }),
        ("pq_signer listed twice", |e| {
            let i = nth_of(e, "pq_signer", 0);
            let dup = e[i].clone();
            e.insert(i + 1, dup);
        }),
        ("ml-dsa key of a length no algorithm has", |e| {
            let i = nth_of(e, "pq_signer", 2);
            let k = e[i]["ml_dsa"].as_str().unwrap()[..200].to_owned();
            e[i]["ml_dsa"] = json!(k);
        }),
        ("key epoch after the last record", |e| {
            let i = nth_of(e, "key_epoch", 0);
            e[i]["since"] = json!(u64::MAX);
        }),
        ("grant naming an invalid collection", |e| {
            let i = nth_of(e, "grant", 0);
            e[i]["collections"] = json!("");
        }),
        ("init after the last commit", |e| {
            let init = e[0].clone();
            e.push(init);
        }),
        ("seal without its slh-dsa signature", |e| {
            let i = nth_of(e, "seal", 0);
            e[i]["slh_signature"] = Value::Null;
            e[i].as_object_mut().unwrap().remove("slh_signature");
        }),
        ("no commit at all", |e| {
            let first = nth_of(e, "commit", 0);
            e.truncate(first);
        }),
    ];
    let bad = run("g1", rich, cases);
    assert!(bad.is_empty(), "the readers disagree:\n{}", bad.join("\n"));
}

/// Pooja's database with SLH-DSA on and only batched records after it.
fn slh_batch(name: &str) -> PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.enable_slh(&pooja).unwrap();
    s.batch(|b| {
        for i in 0..3 {
            b.put(&pooja, format!("Pooja {i}").as_bytes())?;
        }
        Ok(())
    })
    .unwrap();
    path
}

#[test]
fn the_keyless_readers_notice_slh_dsa_taken_out_of_a_batched_database() {
    let path = slh_batch("agree-slh-strip");
    edit_entries(&path, |e| {
        // Its key now starts after the last record, so nothing owed an SLH-DSA signature.
        let i = nth_of(e, "slh_signer", 0);
        e[i]["since"] = json!(1_000_000u64);
        for x in e.iter_mut().filter(|x| x["type"] == "seal") {
            x.as_object_mut().unwrap().remove("slh_signature");
        }
    });
    let v = verdicts(&path);
    println!("open:   {}\naudit:  {}\npython: {}", v[0], v[1], v[2]);
    assert!(agree(&v), "the readers disagree: {v:?}");
}

/// Pooja's two-record database, where the first commit holds init, slot, signer and record 0.
fn first_commit(name: &str) -> PathBuf {
    common::two_records(name)
}

#[test]
fn the_three_readers_agree_on_the_order_inside_one_commit() {
    let path = first_commit("agree-order-show");
    let kinds: Vec<String> = read_entries(&path)
        .iter()
        .map(|e| e["type"].as_str().unwrap().to_owned())
        .collect();
    println!("entries: {kinds:?}");
    let cases: &[(&str, Change)] = &[("record 0 before its signer", |e| {
        let s = nth_of(e, "signer", 0);
        let r = nth_of(e, "record", 0);
        let rec = e.remove(r);
        e.insert(s, rec);
    })];
    let bad = run("g2", first_commit, cases);
    assert!(bad.is_empty(), "the readers disagree:\n{}", bad.join("\n"));
}

/// Pooja's database from tests/fixtures/v5.log, upgraded to format 8 by one write; it keeps the
/// old name "toshi".
fn legacy(name: &str) -> PathBuf {
    let path = tmp(name);
    std::fs::copy("tests/fixtures/v5.log", &path).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"Pooja Gosika").unwrap();
    path
}

#[test]
fn the_three_readers_agree_on_an_empty_name_in_an_old_named_file() {
    let path = legacy("agree-legacy-show");
    let e = read_entries(&path);
    println!(
        "magic: {:?}",
        String::from_utf8_lossy(&std::fs::read(&path).unwrap()[..8])
    );
    println!("init: {}", e[0]);
    let cases: &[(&str, Change)] = &[
        ("init labels empty", |e| e[0]["labels"] = json!("")),
        ("last record labels empty", |e| {
            let i = e.iter().rposition(|x| x["type"] == "record").unwrap();
            e[i]["labels"] = json!("");
        }),
        ("first record labels empty", |e| {
            let i = nth_of(e, "record", 0);
            e[i]["labels"] = json!("");
        }),
    ];
    let bad = run("g3", legacy, cases);
    assert!(bad.is_empty(), "the readers disagree:\n{}", bad.join("\n"));
}
