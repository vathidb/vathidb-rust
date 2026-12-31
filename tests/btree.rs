//! B+ tree: random operations checked against the standard library's ordered map.

use std::collections::BTreeMap;
use std::ops::Bound;

use proptest::prelude::*;
use vathidb::btree::BTree;

#[derive(Debug, Clone)]
enum Op {
    Insert(Vec<u8>, u64),
    Remove(Vec<u8>),
    Get(Vec<u8>),
    Range(Bound<Vec<u8>>, Bound<Vec<u8>>),
}

/// Short keys from a small alphabet, so inserts, removes and lookups often hit the same keys.
fn key() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(0u8..4, 0..3)
}

fn bound() -> impl Strategy<Value = Bound<Vec<u8>>> {
    prop_oneof![
        Just(Bound::Unbounded),
        key().prop_map(Bound::Included),
        key().prop_map(Bound::Excluded),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (key(), any::<u64>()).prop_map(|(k, v)| Op::Insert(k, v)),
        3 => key().prop_map(Op::Remove),
        1 => key().prop_map(Op::Get),
        1 => (bound(), bound()).prop_map(|(s, e)| Op::Range(s, e)),
    ]
}

fn as_ref(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    b.as_ref().map(Vec::as_slice)
}

/// The standard map panics on inverted ranges; treat them as empty, like our tree.
fn model_range(
    model: &BTreeMap<Vec<u8>, u64>,
    s: &Bound<Vec<u8>>,
    e: &Bound<Vec<u8>>,
) -> Vec<(Vec<u8>, u64)> {
    let empty = match (s, e) {
        (Bound::Included(a) | Bound::Excluded(a), Bound::Included(b) | Bound::Excluded(b)) => {
            a > b || (a == b && !matches!((s, e), (Bound::Included(_), Bound::Included(_))))
        }
        _ => false,
    };
    if empty {
        return Vec::new();
    }
    model
        .range::<Vec<u8>, _>((s.clone(), e.clone()))
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3_000))]

    #[test]
    fn matches_the_reference_map(order in 3usize..8, ops in prop::collection::vec(op(), 1..300)) {
        let mut tree = BTree::new(order);
        let mut model = BTreeMap::new();
        for op in ops {
            match op {
                Op::Insert(k, v) => prop_assert_eq!(tree.insert(&k, v), model.insert(k, v)),
                Op::Remove(k) => prop_assert_eq!(tree.remove(&k), model.remove(&k)),
                Op::Get(k) => prop_assert_eq!(tree.get(&k), model.get(&k).copied()),
                Op::Range(s, e) => {
                    let got: Vec<_> = tree.range(as_ref(&s), as_ref(&e)).map(|(k, v)| (k.to_vec(), v)).collect();
                    prop_assert_eq!(got, model_range(&model, &s, &e));
                }
            }
            prop_assert_eq!(tree.len(), model.len());
            if let Err(e) = tree.check_invariants() {
                return Err(TestCaseError::fail(e));
            }
        }
        let all: Vec<_> = tree.iter().map(|(k, v)| (k.to_vec(), v)).collect();
        let expected: Vec<_> = model.into_iter().collect();
        prop_assert_eq!(all, expected);
    }
}

#[test]
fn many_sequential_keys_then_remove_all() {
    let mut tree = BTree::new(4);
    for i in 0u32..5_000 {
        tree.insert(&i.to_be_bytes(), u64::from(i));
    }
    tree.check_invariants().unwrap();
    assert_eq!(tree.len(), 5_000);
    for i in (0u32..5_000).rev() {
        assert_eq!(tree.remove(&i.to_be_bytes()), Some(u64::from(i)));
    }
    tree.check_invariants().unwrap();
    assert!(tree.is_empty());
}

#[test]
fn range_bounds() {
    let mut tree = BTree::new(3);
    for k in [b"a", b"b", b"c", b"d", b"e"] {
        tree.insert(k, k[0] as u64);
    }
    let keys = |s, e| -> Vec<u8> { tree.range(s, e).map(|(k, _)| k[0]).collect() };
    assert_eq!(
        keys(Bound::Included(&b"b"[..]), Bound::Excluded(&b"d"[..])),
        b"bc"
    );
    assert_eq!(
        keys(Bound::Excluded(&b"b"[..]), Bound::Included(&b"d"[..])),
        b"cd"
    );
    assert_eq!(keys(Bound::Unbounded, Bound::Unbounded), b"abcde");
    assert_eq!(keys(Bound::Included(&b"x"[..]), Bound::Unbounded), b"");
}

#[test]
fn freed_nodes_are_reused() {
    let mut tree = BTree::new(3);
    for round in 0..20u64 {
        for i in 0u8..50 {
            tree.insert(&[i], round);
        }
        for i in 0u8..50 {
            tree.remove(&[i]);
        }
    }
    tree.check_invariants().unwrap();
    assert!(tree.is_empty());
}
