//! Open, the keyless audit and the Python verifier give the same verdict on edge-case files.

mod common;

use std::path::{Path, PathBuf};

use common::log::{edit_entries, nth_of, read_entries, write_entries};
use common::{PASSWORD, open, tmp};
use serde_json::Value;
use vathidb::signing::{Identity, Level};
use vathidb::store::{Approval, Member, Store, audit_file, council_sign, database_salt};
use vathidb::{Labels, VathiDbError};

/// [open, keyless audit, python] verdicts; the Python verifier must always print a verdict.
fn verdicts(path: &Path) -> [bool; 3] {
    let open = Store::options().open(path, PASSWORD);
    let out = std::process::Command::new("python3")
        .args(["-I", "tools/verify/vathidb_verify.py"])
        .arg(path)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.starts_with("ok") || said.starts_with("FAILED"),
        "{said}"
    );
    [open.is_ok(), audit_file(path).is_ok(), out.status.success()]
}

fn py_ed25519(public: &str, msg: &str, sig: &str) -> bool {
    let code = format!(
        "import sys; sys.path.insert(0, 'tools/verify'); import ed25519; \
         print(ed25519.verify(bytes.fromhex('{public}'), bytes.fromhex('{msg}'), bytes.fromhex('{sig}')))"
    );
    let out = std::process::Command::new("python3")
        .args(["-I", "-c", &code])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim() == "True"
}

#[test]
fn python_refuses_small_order_ed25519_keys_and_r_as_rust_does() {
    let msg = hex::encode(b"vathidb record v2|Pooja");
    let ident = "0100000000000000000000000000000000000000000000000000000000000000";
    let order2 = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
    let sig_zero = format!("{ident}{}", "00".repeat(32));
    let real_a = "6f6ca5462ae560235abfc4bf18f762edd72bc1a7de9e49eec0aeb5ecaa8d37ce";
    let real_msg = hex::encode(b"vathidb record v2|forged");
    let real_sig = "0100000000000000000000000000000000000000000000000000000000000000d0d39ca4e8c10ecf1ec5e6d5e90d6c4045075a55a43c8d993cf9ec9e82720b0a";
    for (a, m, s) in [
        (ident, msg.as_str(), sig_zero.as_str()),
        (order2, msg.as_str(), sig_zero.as_str()),
        (real_a, real_msg.as_str(), real_sig),
    ] {
        assert!(!py_ed25519(a, m, s), "python accepted a small-order point");
    }
    let id = Identity::from_bytes(&[7; 32]);
    let sig = id.sign(b"Pooja Gosika");
    let ok = py_ed25519(
        &hex::encode(id.public_key()),
        &hex::encode(b"Pooja Gosika"),
        &hex::encode(sig),
    );
    assert!(ok, "python refused a good signature");
}

#[test]
fn a_retirement_moved_before_its_records_is_refused_by_every_reader() {
    let path = tmp("agree-retro-retire");
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja Gosika").unwrap();
    let gosika = Identity::with_level(&[9; 32], Labels::Current, Level::Standard);
    s.trust(&gosika.public()).unwrap();
    s.put(&gosika, b"gosika 1").unwrap();
    s.put(&gosika, b"gosika 2").unwrap();
    s.retire_signer(&gosika.public_key()).unwrap();
    drop(s);
    assert_eq!(verdicts(&path), [true; 3]);
    edit_entries(&path, |e| {
        let r = nth_of(e, "signer_retired", 0);
        e[r]["until"] = 1.into();
    });
    assert_eq!(verdicts(&path), [false; 3]);
}

#[test]
fn a_malformed_entry_after_the_last_commit_is_ignored_by_every_reader() {
    let path = common::two_records("agree-tail");
    let mut e = read_entries(&path);
    e.push(serde_json::json!({"type": "signer", "public_key": "abcd"}));
    write_entries(&path, &e);
    assert_eq!(verdicts(&path), [true; 3]);
}

#[test]
fn an_init_salt_of_the_wrong_length_is_refused_by_every_reader() {
    let path = tmp("agree-short-salt");
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja").unwrap();
    drop(s);
    edit_entries(&path, |e| {
        let first_commit = nth_of(e, "commit", 0);
        e.truncate(first_commit + 1);
        e.retain(|x| x["type"] != "record");
        let c = nth_of(e, "commit", 0);
        e[c].as_object_mut().unwrap().remove("root");
        let salt = e[0]["salt"].as_str().unwrap().to_string();
        e[0]["salt"] = salt[..30].to_string().into();
    });
    assert_eq!(verdicts(&path), [false; 3]);
}

/// A 2-of-3 council that approved one new signer.
fn governed(name: &str) -> PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja Gosika").unwrap();
    let ids: Vec<Identity> = (1..=3u8).map(|i| Identity::from_bytes(&[i; 32])).collect();
    s.set_council(ids.iter().map(Member::of).collect(), 2)
        .unwrap();
    let pooja = Identity::from_bytes(&[9; 32]);
    let Err(VathiDbError::ApprovalNeeded(action)) = s.trust(&pooja.public()) else {
        panic!("expected a council refusal");
    };
    let salt = database_salt(&path).unwrap();
    let signatures = (0..2u32)
        .map(|i| council_sign(&ids[i as usize], i, &salt, &action))
        .collect();
    s.approve(Approval { action, signatures }).unwrap();
    s.trust(&pooja.public()).unwrap();
    drop(s);
    path
}

fn council_case(name: &str, edit: impl FnOnce(&mut Vec<Value>)) -> [bool; 3] {
    let path = governed(&format!("agree-council-{name}"));
    assert_eq!(verdicts(&path), [true; 3], "baseline");
    edit_entries(&path, edit);
    verdicts(&path)
}

fn set(
    kind: &'static str,
    field: &'static str,
    f: fn(&str) -> String,
) -> impl FnOnce(&mut Vec<Value>) {
    move |e| {
        let i = nth_of(e, kind, 0);
        let old = e[i][field].as_str().unwrap().to_string();
        e[i][field] = f(&old).into();
    }
}

/// A case name, the entry kind and field to change, and the change.
type Edit = (&'static str, &'static str, &'static str, fn(&str) -> String);

#[test]
fn council_numbers_and_lines_have_one_spelling_for_every_reader() {
    let cases: [Edit; 6] = [
        ("plus", "council", "counts", |c| format!("+{c}")),
        ("zeros", "council", "counts", |c| format!("000{c}")),
        ("arabic", "council", "counts", |c| {
            format!("\u{661}{}", &c[1..])
        }),
        ("superscript", "council", "counts", |c| {
            format!("\u{b9}{}", &c[1..])
        }),
        ("padded", "council", "members", |m| format!("  {m}\r")),
        ("index", "approval", "signatures", |s| format!("+0{s}")),
    ];
    for (name, kind, field, f) in cases {
        assert_eq!(
            council_case(name, set(kind, field, f)),
            [false; 3],
            "{name}"
        );
    }
}
