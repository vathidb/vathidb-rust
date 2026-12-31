//! QA: frames spliced, duplicated or reordered within or across databases must be rejected.

mod common;

use std::path::{Path, PathBuf};

use common::log::{nth_of, read_entries, write_entries};
use common::qa::{State, audit, state_of};
use common::{PASSWORD, two_records};
use serde_json::Value;

/// Two databases with the same password, each holding records "first" and "second".
fn pair(name: &str) -> (PathBuf, Vec<Value>, Vec<Value>) {
    let a = two_records(&format!("{name}-a"));
    let b = two_records(&format!("{name}-b"));
    let (ea, eb) = (read_entries(&a), read_entries(&b));
    (a, ea, eb)
}

/// Write the entries over `path` and require open to fail; the audit must not panic either.
fn assert_rejected(path: &Path, entries: &[Value]) {
    write_entries(path, entries);
    assert!(
        audit(&std::fs::read(path).unwrap()).is_some(),
        "audit panicked"
    );
    match common::open(path, PASSWORD) {
        Ok(s) => panic!("accepted, with state {:?}", state_of(&s)),
        Err(e) => eprintln!("rejected: {e:?}"),
    }
}

#[test]
fn appending_another_databases_frames_is_rejected() {
    let (a, ea, eb) = pair("qa-splice-cat");
    assert_rejected(&a, &[&ea[..], &eb[1..]].concat());
}

#[test]
fn appending_another_databases_last_change_is_rejected() {
    let (a, ea, eb) = pair("qa-splice-tail");
    let tail = &eb[nth_of(&eb, "record", 1)..];
    assert_rejected(&a, &[&ea[..], tail].concat());
}

#[test]
fn replacing_the_last_change_with_another_databases_is_rejected() {
    let (a, ea, eb) = pair("qa-splice-swap-tail");
    let cut = nth_of(&ea, "record", 1);
    assert_rejected(&a, &[&ea[..cut], &eb[cut..]].concat());
}

#[test]
fn raw_frames_of_two_files_concatenated_are_rejected() {
    let a = two_records("qa-splice-raw-a");
    let b = two_records("qa-splice-raw-b");
    let mut bytes = std::fs::read(&a).unwrap();
    bytes.extend(&std::fs::read(&b).unwrap()[8..]);
    std::fs::write(&a, &bytes).unwrap();
    assert!(audit(&bytes).is_some());
    assert!(common::open(&a, PASSWORD).is_err());
}

#[test]
fn swapping_a_record_between_databases_is_rejected() {
    let (a, mut ea, eb) = pair("qa-splice-swap-rec");
    let i = nth_of(&ea, "record", 0);
    ea[i] = eb[i].clone();
    assert_rejected(&a, &ea);
}

#[test]
fn swapping_commit_tags_between_databases_is_rejected() {
    let (a, mut ea, eb) = pair("qa-splice-swap-tag");
    let i = nth_of(&ea, "commit", 1);
    ea[i] = eb[i].clone();
    assert_rejected(&a, &ea);
}

#[test]
fn reordering_two_records_is_rejected() {
    let path = two_records("qa-splice-reorder");
    let mut e = read_entries(&path);
    let (i, j) = (nth_of(&e, "record", 0), nth_of(&e, "record", 1));
    e.swap(i, j);
    assert_rejected(&path, &e);
}

#[test]
fn moving_a_commit_past_the_next_record_is_rejected() {
    let path = two_records("qa-splice-move-commit");
    let mut e = read_entries(&path);
    let i = nth_of(&e, "commit", 0);
    e.swap(i, i + 1);
    assert_rejected(&path, &e);
}

#[test]
fn replaying_the_last_change_twice_is_rejected() {
    let path = two_records("qa-splice-replay");
    let e = read_entries(&path);
    let change = &e[nth_of(&e, "record", 1)..];
    assert_rejected(&path, &[&e[..], change].concat());
}

#[test]
fn a_duplicated_commit_is_rejected() {
    let path = two_records("qa-splice-dup-commit");
    let mut e = read_entries(&path);
    e.push(e.last().unwrap().clone());
    assert_rejected(&path, &e);
}

#[test]
fn another_databases_uncommitted_record_after_the_end_is_ignored() {
    let (a, ea, eb) = pair("qa-splice-uncommitted");
    let foreign = eb[nth_of(&eb, "record", 1)].clone();
    write_entries(&a, &[&ea[..], &[foreign]].concat());
    let s = common::open(&a, PASSWORD).unwrap();
    let want = State {
        records: vec![b"first".to_vec(), b"second".to_vec()],
        slh: false,
    };
    assert_eq!(state_of(&s), want);
}
