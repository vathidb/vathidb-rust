//! Collections and documents: CRUD, history, persistence, and a model-based property test.

mod common;

use std::collections::BTreeMap;

use common::{PASSWORD, tmp};
use proptest::prelude::*;
use vathidb::{Store, VathiDbError};

fn open(path: &std::path::Path) -> Store {
    common::open(path, PASSWORD).unwrap()
}

#[test]
fn insert_get_update_delete() {
    let path = tmp("docs-crud");
    let mut s = open(&path);
    let me = s.owner_identity();
    s.insert(&me, "users", "pooja", b"v1").unwrap();
    assert_eq!(*s.get_doc("users", "pooja").unwrap(), b"v1");
    s.update(&me, "users", "pooja", b"v2").unwrap();
    assert_eq!(*s.get_doc("users", "pooja").unwrap(), b"v2");
    s.delete(&me, "users", "pooja").unwrap();
    assert!(matches!(
        s.get_doc("users", "pooja"),
        Err(VathiDbError::DocumentNotFound { .. })
    ));
}

#[test]
fn insert_refuses_duplicates_and_update_delete_need_an_existing_document() {
    let mut s = open(&tmp("docs-errors"));
    let me = s.owner_identity();
    s.insert(&me, "users", "pooja", b"v1").unwrap();
    assert!(matches!(
        s.insert(&me, "users", "pooja", b"x"),
        Err(VathiDbError::DocumentExists { .. })
    ));
    assert!(matches!(
        s.update(&me, "users", "pooja-gosika", b"x"),
        Err(VathiDbError::DocumentNotFound { .. })
    ));
    assert!(matches!(
        s.delete(&me, "users", "pooja-gosika"),
        Err(VathiDbError::DocumentNotFound { .. })
    ));
}

#[test]
fn documents_survive_reopen_with_sorted_keys_and_full_history() {
    let path = tmp("docs-reopen");
    let mut s = open(&path);
    let me = s.owner_identity();
    for k in ["pooja_gosika", "pooja", "pooja-gosika"] {
        s.insert(&me, "users", k, k.as_bytes()).unwrap();
    }
    s.insert(&me, "orders", "1", b"order").unwrap();
    s.update(&me, "users", "pooja", b"pooja v2").unwrap();
    s.delete(&me, "users", "pooja-gosika").unwrap();
    let s = open(&path);
    assert_eq!(s.keys("users"), ["pooja", "pooja_gosika"]);
    assert_eq!(s.collections(), ["orders", "users"]);
    assert_eq!(*s.get_doc("users", "pooja").unwrap(), b"pooja v2");
    assert_eq!(s.history("users", "pooja").len(), 2);
    assert_eq!(s.history("users", "pooja-gosika").len(), 2);
}

#[test]
fn a_deleted_key_can_be_inserted_again() {
    let mut s = open(&tmp("docs-reinsert"));
    let me = s.owner_identity();
    s.insert(&me, "c", "k", b"a").unwrap();
    s.delete(&me, "c", "k").unwrap();
    s.insert(&me, "c", "k", b"b").unwrap();
    assert_eq!(*s.get_doc("c", "k").unwrap(), b"b");
    assert_eq!(s.history("c", "k").len(), 3);
}

#[test]
fn plain_records_and_documents_coexist() {
    let path = tmp("docs-mixed");
    let mut s = open(&path);
    let me = s.owner_identity();
    s.put(&me, b"plain").unwrap();
    s.insert(&me, "c", "k", b"doc").unwrap();
    let s = open(&path);
    assert_eq!(*s.get(0).unwrap(), b"plain");
    assert_eq!(*s.get_doc("c", "k").unwrap(), b"doc");
}

#[test]
fn plain_put_cannot_forge_a_document() {
    let mut s = open(&tmp("docs-prefix"));
    let me = s.owner_identity();
    for labels in vathidb::Labels::ALL {
        let mut data = labels.doc_magic().to_vec();
        data.extend(b"anything");
        assert!(matches!(
            s.put(&me, &data),
            Err(VathiDbError::ReservedPrefix)
        ));
    }
}

#[test]
fn invalid_names_are_refused() {
    let mut s = open(&tmp("docs-names"));
    let me = s.owner_identity();
    assert!(matches!(
        s.insert(&me, "", "k", b"x"),
        Err(VathiDbError::InvalidName(_))
    ));
    assert!(matches!(
        s.insert(&me, "c", &"k".repeat(300), b"x"),
        Err(VathiDbError::InvalidName(_))
    ));
}

#[derive(Debug, Clone)]
enum Op {
    Insert(u8, u8, Vec<u8>),
    Update(u8, u8, Vec<u8>),
    Delete(u8, u8),
}

fn op() -> impl Strategy<Value = Op> {
    let body = prop::collection::vec(any::<u8>(), 0..32);
    prop_oneof![
        (0u8..2, 0u8..4, body.clone()).prop_map(|(c, k, b)| Op::Insert(c, k, b)),
        (0u8..2, 0u8..4, body).prop_map(|(c, k, b)| Op::Update(c, k, b)),
        (0u8..2, 0u8..4).prop_map(|(c, k)| Op::Delete(c, k)),
    ]
}

proptest! {
    // Each case derives a key and verifies hybrid signatures on reopen, so keep it small.
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn matches_a_reference_map_before_and_after_reopen(ops in prop::collection::vec(op(), 1..30)) {
        let path = tmp("docs-prop");
        let mut s = open(&path);
        let me = s.owner_identity();
        let mut model: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
        for op in ops {
            let (c, k) = match &op {
                Op::Insert(c, k, _) | Op::Update(c, k, _) | Op::Delete(c, k) => (format!("c{c}"), format!("k{k}")),
            };
            let exists = model.contains_key(&(c.clone(), k.clone()));
            match op {
                Op::Insert(_, _, b) => {
                    prop_assert_eq!(s.insert(&me, &c, &k, &b).is_ok(), !exists);
                    model.entry((c, k)).or_insert(b);
                }
                Op::Update(_, _, b) => {
                    prop_assert_eq!(s.update(&me, &c, &k, &b).is_ok(), exists);
                    if exists { model.insert((c, k), b); }
                }
                Op::Delete(..) => {
                    prop_assert_eq!(s.delete(&me, &c, &k).is_ok(), exists);
                    model.remove(&(c, k));
                }
            }
        }
        let s = open(&path);
        for c in ["c0", "c1"] {
            let expected: Vec<String> = model.keys().filter(|(mc, _)| mc == c).map(|(_, k)| k.clone()).collect();
            prop_assert_eq!(s.keys(c), expected);
        }
        for ((c, k), body) in &model {
            prop_assert_eq!(&*s.get_doc(c, k).unwrap(), body);
        }
    }
}
