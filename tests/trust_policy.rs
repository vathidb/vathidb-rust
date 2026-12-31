//! `VATHIDB_TRUST`: a policy file names the witnesses and their keys, so nothing is trusted on
//! first use and a witness answering with another key is refused.

mod common;

use common::tmp;
use common::witness_cli::{vathidb_in, witness};
use std::process::Output;
use vathidb::witness::{Book, encode_key};

/// Run the CLI with the shared state folder for these tests.
fn vathidb(args: &[&str], env: &[(&str, &str)]) -> Output {
    vathidb_in(&std::env::temp_dir().join("vathidb-trust-state"), args, env)
}

#[test]
fn a_trust_policy_pins_witnesses_ahead_of_time() {
    let dir = tmp("trust-witness").with_extension("d");
    let address = witness(&dir);
    let key = vathidb(&["witness-key", dir.to_str().unwrap()], &[]);
    let line = String::from_utf8_lossy(&key.stdout)
        .trim()
        .replace("<address>", &address);
    assert!(line.starts_with("witness 127.0.0.1:"), "{line}");
    let policy = tmp("trust-policy");
    std::fs::write(&policy, format!("# Pooja Gosika's witness\n{line}\n")).unwrap();
    let (db, policy) = (tmp("trust-db"), policy.to_str().unwrap().to_owned());
    let db = db.to_str().unwrap();
    let trust = [("VATHIDB_TRUST", policy.as_str())];
    let put = vathidb(&["put", db, "from Pooja"], &trust);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&vathidb(&["get", db, "0"], &trust).stdout).trim(),
        "from Pooja"
    );
}

#[test]
fn a_witness_with_another_key_is_refused() {
    let address = witness(&tmp("trust-real").with_extension("d"));
    let other = tmp("trust-other").with_extension("d");
    let _ = std::fs::remove_dir_all(&other);
    let wrong = encode_key(&Book::new(&other).unwrap().key());
    let policy = tmp("trust-wrong");
    std::fs::write(&policy, format!("witness {address} {wrong}\n")).unwrap();
    let policy = policy.to_str().unwrap();
    let db = tmp("trust-wrong-db");
    let put = vathidb(
        &["put", db.to_str().unwrap(), "from Pooja"],
        &[("VATHIDB_TRUST", policy)],
    );
    assert_eq!(put.status.code(), Some(1));
    let why = String::from_utf8_lossy(&put.stderr);
    assert!(
        why.contains("not signed by the pinned witness") || why.contains("cosign"),
        "{why}"
    );
}

#[test]
fn a_policy_and_a_witness_list_together_are_a_usage_error() {
    let db = tmp("trust-both");
    let env = [
        ("VATHIDB_TRUST", "policy"),
        ("VATHIDB_WITNESS", "127.0.0.1:1"),
    ];
    assert_eq!(
        vathidb(&["put", db.to_str().unwrap(), "x"], &env)
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn witness_key_never_makes_a_new_key() {
    let dir = tmp("trust-typo").with_extension("d");
    for cmd in ["witness-key", "witness-vkey"] {
        let o = vathidb(&[cmd, dir.to_str().unwrap()], &[]);
        assert!(!o.status.success(), "{cmd}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("no witness key"));
    }
    assert!(!dir.join("witness.key").exists());
}
