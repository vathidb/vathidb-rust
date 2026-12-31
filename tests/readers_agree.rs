//! Open, the keyless audit and the Python verifier judge reordered or edited files the same way, as docs/FORMAT.md section 1 says.

mod common;

use std::path::{Path, PathBuf};

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, open, tmp};
use vathidb::Labels;
use vathidb::signing::{Identity, Level};
use vathidb::store::{Store, audit_file};

/// Whether open, the keyless audit and the Python verifier accept the file.
fn accepted(path: &Path) -> [bool; 3] {
    let python = std::process::Command::new("python3")
        .args(["tools/verify/vathidb_verify.py".as_ref(), path.as_os_str()])
        .output()
        .unwrap();
    let opened = Store::options().open(path, PASSWORD).is_ok();
    [opened, audit_file(path).is_ok(), python.status.success()]
}

/// Owner records, gosika trusted then raised to the high level, and Pooja Gosika's key trusted, rewritten as one commit.
fn raised_in_one_commit(name: &str) -> PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let gosika = Identity::with_level(&[9; 32], Labels::Current, Level::Standard);
    s.trust(&gosika.public()).unwrap();
    s.put(&gosika, b"gosika").unwrap();
    s.upgrade_signer(&Identity::with_level(
        &[9; 32],
        Labels::Current,
        Level::High,
    ))
    .unwrap();
    let pooja_gosika = Identity::with_level(&[10; 32], Labels::Current, Level::High);
    s.trust(&pooja_gosika.public()).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    drop(s);
    assert_eq!(accepted(&path), [true; 3]);
    path
}

#[test]
fn a_key_slot_with_pbkdf2_settings_out_of_range_is_refused_by_all_three() {
    let path = tmp("slot-pbkdf2-rounds");
    let mut s = Store::options().fips().open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja Gosika").unwrap();
    drop(s);
    edit_entries(&path, |e| {
        let slot = nth_of(e, "key_slot", 0);
        e[slot]["kdf"]["iterations"] = 1000.into();
    });
    assert_eq!(accepted(&path), [false; 3]);
}

#[test]
fn a_key_raise_followed_by_another_signers_key_is_refused_by_all_three() {
    let path = raised_in_one_commit("raise-other-key");
    edit_entries(&path, |e| {
        let raise = nth_of(e, "key_raise", 0);
        e.remove(raise + 1);
        assert_eq!(e[raise + 1]["type"], "pq_signer");
        assert_ne!(e[raise + 1]["public_key"], e[raise]["public_key"]);
    });
    assert_eq!(accepted(&path), [false; 3]);
}

#[test]
fn a_seal_before_its_records_is_refused_by_all_three() {
    let path = tmp("seal-first");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.batch(|b| (0..3).try_for_each(|i| b.put(&pooja, format!("Pooja {i}").as_bytes()).map(drop)))
        .unwrap();
    drop(s);
    edit_entries(&path, |e| {
        let seal = nth_of(e, "seal", 0);
        let first = nth_of(e, "record", 1);
        let x = e.remove(seal);
        e.insert(first, x);
    });
    assert_eq!(accepted(&path), [false; 3]);
}

#[test]
fn a_record_whose_signer_comes_in_a_later_commit_is_refused_by_all_three() {
    let path = common::two_records("signer-later");
    edit_entries(&path, |e| {
        let signer = nth_of(e, "signer", 0);
        let x = e.remove(signer);
        let c = nth_of(e, "commit", 0);
        e.insert(c + 1, x);
    });
    assert_eq!(accepted(&path), [false; 3]);
}

#[test]
fn ml_dsa_keys_swapped_inside_a_commit_fail_the_tag_check() {
    let path = raised_in_one_commit("pq-swap");
    edit_entries(&path, |e| {
        let (a, b) = (nth_of(e, "pq_signer", 0), nth_of(e, "pq_signer", 1));
        assert_ne!(e[a]["public_key"], e[b]["public_key"]);
        e.swap(a, b);
    });
    // FORMAT.md: the tag covers pq_signer entries in file order; keyless readers can't check the tag.
    assert_eq!(accepted(&path), [false, true, true]);
}
