//! The keyless audit accepts only what a full open accepts.

mod common;

use std::fs;

use common::log::{edit_entries, nth_of};
use common::{PASSWORD, tmp, two_records};
use serde_json::Value;
use vathidb::KdfParams;
use vathidb::store::{SlotKind, audit_file};
use vathidb::workers::{Backup, KeyKeeper, Verifier, Worker};

/// Change Pooja's two-record database, then require open, the verifier and the backup clerk
/// to all refuse it, and no backup to be saved.
fn assert_all_refuse(name: &str, change: impl FnOnce(&mut Vec<Value>)) {
    let path = two_records(name);
    edit_entries(&path, change);
    assert!(common::open(&path, PASSWORD).is_err(), "open accepted it");
    let verified = Verifier::new(&path).run();
    assert!(verified.is_err(), "verifier: {verified:?}");
    let dir = tmp(&format!("{name}-backups"));
    let _ = fs::remove_dir_all(&dir);
    let saved = Backup::new(&path, &dir).run();
    assert!(saved.is_err(), "backup clerk: {saved:?}");
    let count = fs::read_dir(&dir).map_or(0, |d| d.count());
    assert_eq!(count, 0, "a backup that cannot be opened was saved");
}

#[test]
fn a_repeated_commit_is_refused_by_every_check() {
    assert_all_refuse("pooja-audit-dup", |e| e.push(e.last().unwrap().clone()));
}

#[test]
fn a_second_init_entry_is_refused_by_every_check() {
    assert_all_refuse("pooja-audit-init", |e| e.push(e[0].clone()));
}

#[test]
fn a_log_without_any_commit_is_refused_by_every_check() {
    assert_all_refuse("pooja-audit-none", |e| {
        let first_commit = nth_of(e, "commit", 0);
        e.truncate(first_commit);
    });
}

#[test]
fn the_key_keeper_ignores_a_key_slot_after_the_last_commit() {
    let path = two_records("pooja-audit-slot");
    edit_entries(&path, |e| {
        let mut slot = e[nth_of(e, "key_slot", 0)].clone();
        slot["kind"] = "recovery".into();
        slot.as_object_mut().unwrap().remove("kdf");
        e.push(slot);
    });
    let s = common::open(&path, PASSWORD).unwrap();
    assert!(!s.key_slots().contains(&SlotKind::Recovery));
    drop(s);
    let mut keeper = KeyKeeper::new(&path).min_kdf(KdfParams::MINIMUM);
    let err = keeper.run().unwrap_err().to_string();
    assert!(err.contains("no recovery key"), "{err}");
}

/// Pooja's database after a key rotation, so it holds a key epoch.
fn rotated(name: &str) -> std::path::PathBuf {
    let path = two_records(name);
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"third").unwrap();
    path
}

/// Change the rotated database, then require open and the keyless audit to refuse it.
fn assert_both_refuse(name: &str, change: impl FnOnce(&mut Vec<Value>)) {
    let path = rotated(name);
    edit_entries(&path, change);
    assert!(common::open(&path, PASSWORD).is_err(), "open accepted it");
    assert!(
        audit_file(&path).is_err(),
        "audit accepted a file open refuses"
    );
}

#[test]
fn more_key_slots_than_the_limit_are_refused_by_the_audit() {
    assert_both_refuse("pooja-audit-slots", |e| {
        let at = nth_of(e, "key_slot", 0);
        let slot = e[at].clone();
        (0..8).for_each(|_| e.insert(at, slot.clone()));
    });
}

#[test]
fn a_key_slot_with_upper_case_hex_is_refused_by_the_audit() {
    assert_both_refuse("pooja-audit-hex", |e| {
        let at = nth_of(e, "key_slot", 0);
        let upper = e[at]["wrapped"].as_str().unwrap().to_uppercase();
        e[at]["wrapped"] = upper.into();
    });
}

#[test]
fn key_epochs_out_of_order_are_refused_by_the_audit() {
    assert_both_refuse("pooja-audit-epoch", |e| {
        let at = nth_of(e, "key_epoch", 0);
        e[at]["since"] = u64::MAX.into();
    });
}

#[test]
fn unsafe_argon2id_settings_are_refused_by_the_audit() {
    assert_both_refuse("pooja-audit-kdf", |e| {
        e[0]["kdf"]["memory_kib"] = u32::MAX.into();
    });
}

/// Add a field the format does not define to the first entry of `kind`.
fn add_field(name: &str, kind: &str, field: &[&str]) {
    assert_all_refuse(name, |e| {
        let i = nth_of(e, kind, 0);
        let mut at = &mut e[i];
        for part in &field[..field.len() - 1] {
            at = &mut at[*part];
        }
        at[field[field.len() - 1]] = "added by someone without the password".into();
    });
}

#[test]
fn an_unknown_field_in_a_record_is_refused() {
    add_field("pooja-extra-record", "record", &["note"]);
}

#[test]
fn an_unknown_field_in_a_commit_is_refused() {
    add_field("pooja-extra-commit", "commit", &["note"]);
}

#[test]
fn an_unknown_field_in_a_key_slot_is_refused() {
    add_field("pooja-extra-slot", "key_slot", &["note"]);
}

#[test]
fn an_unknown_field_in_the_argon2id_settings_is_refused() {
    add_field("pooja-extra-kdf", "init", &["kdf", "note"]);
}
