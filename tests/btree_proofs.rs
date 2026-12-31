//! Authenticated B+ tree: proofs and page files checked against the standard library's map.

use std::collections::BTreeMap;
use std::ops::{Bound, RangeBounds};

use proptest::prelude::*;
use vathidb::VathiDbError;
use vathidb::btree::{BTree, DiskTree, Proof};

fn key() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(0u8..6, 0..3)
}

fn bound() -> impl Strategy<Value = Bound<Vec<u8>>> {
    prop_oneof![
        Just(Bound::Unbounded),
        key().prop_map(Bound::Included),
        key().prop_map(Bound::Excluded),
    ]
}

fn r(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    b.as_ref().map(Vec::as_slice)
}

/// Entries of the model inside the range; an inverted range holds nothing.
fn expected(
    m: &BTreeMap<Vec<u8>, u64>,
    s: &Bound<Vec<u8>>,
    e: &Bound<Vec<u8>>,
) -> Vec<(Vec<u8>, u64)> {
    let range = (r(s), r(e));
    m.iter()
        .filter(|(k, _)| range.contains(k.as_slice()))
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

fn path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vathidb-bt-{name}-{}", std::process::id()))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn proofs_and_pages_match_the_map(
        order in 3usize..7,
        entries in prop::collection::vec((key(), any::<u64>(), any::<bool>()), 0..120),
        ranges in prop::collection::vec((bound(), bound()), 1..8),
    ) {
        let (mut tree, mut model) = (BTree::new(order), BTreeMap::new());
        for (k, v, keep) in entries {
            tree.insert(&k, v);
            model.insert(k.clone(), v);
            if !keep {
                tree.remove(&k);
                model.remove(&k);
            }
        }
        let root = tree.root_hash();
        let file = path(&format!("prop-{order}"));
        prop_assert_eq!(tree.write_pages(&file).unwrap(), root);
        let disk = DiskTree::open_expecting(&file, &root).unwrap();
        prop_assert_eq!(disk.len().unwrap(), model.len() as u64);
        for (s, e) in &ranges {
            let want = expected(&model, s, e);
            prop_assert_eq!(&tree.prove(r(s), r(e)).verify(&root, r(s), r(e)).unwrap(), &want);
            prop_assert_eq!(&disk.range(r(s), r(e)).unwrap(), &want);
        }
        for k in [vec![], vec![0], vec![3, 1], vec![5, 5]] {
            let want = model.get(&k).copied();
            prop_assert_eq!(tree.prove_key(&k).verify_key(&root, &k).unwrap(), want);
            prop_assert_eq!(disk.get(&k).unwrap(), want);
        }
        let _ = std::fs::remove_file(file);
    }
}

fn sample() -> BTree {
    let mut tree = BTree::new(4);
    for i in 0u32..200 {
        tree.insert(format!("pooja-{i:03}").as_bytes(), u64::from(i));
    }
    tree
}

/// Replace the first leaf in a proof with what `f` makes of it.
fn edit_leaf(p: &mut Proof, f: &dyn Fn(&mut Proof)) -> bool {
    match p {
        Proof::Leaf { .. } => {
            f(p);
            true
        }
        Proof::Internal { children, .. } => children.iter_mut().any(|c| edit_leaf(c, f)),
        Proof::Hash(_) => false,
    }
}

#[test]
fn a_proof_shows_absence() {
    let tree = sample();
    let root = tree.root_hash();
    let proof = tree.prove_key(b"pooja-050x");
    assert_eq!(proof.verify_key(&root, b"pooja-050x").unwrap(), None);
    assert_eq!(
        tree.prove_key(b"pooja-050")
            .verify_key(&root, b"pooja-050")
            .unwrap(),
        Some(50)
    );
}

#[test]
fn changed_or_missing_proof_parts_are_refused() {
    let tree = sample();
    let root = tree.root_hash();
    let (s, e) = (
        Bound::Included(&b"pooja-010"[..]),
        Bound::Excluded(&b"pooja-020"[..]),
    );
    let proof = tree.prove(s, e);
    assert_eq!(proof.verify(&root, s, e).unwrap().len(), 10);

    let mut changed = proof.clone();
    assert!(edit_leaf(
        &mut changed,
        &|l| if let Proof::Leaf { vals, .. } = l {
            vals[0] += 1;
        }
    ));
    assert!(matches!(
        changed.verify(&root, s, e),
        Err(VathiDbError::Authentication)
    ));

    let mut hidden = proof.clone();
    assert!(edit_leaf(&mut hidden, &|l| *l = Proof::Hash(l.hash())));
    assert_eq!(hidden.hash(), root);
    assert!(matches!(
        hidden.verify(&root, s, e),
        Err(VathiDbError::Authentication)
    ));

    let wider = (Bound::Unbounded, Bound::Unbounded);
    assert!(proof.verify(&root, wider.0, wider.1).is_err());
}

#[test]
fn a_changed_page_is_caught_when_read() {
    let tree = sample();
    let file = path("tamper");
    let root = tree.write_pages(&file).unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    // A byte inside one of the first nodes written.
    bytes[60] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    let disk = DiskTree::open_expecting(&file, &root).unwrap();
    assert!(disk.range(Bound::Unbounded, Bound::Unbounded).is_err());
    assert!(matches!(
        DiskTree::open_expecting(&file, &[0; 32]),
        Err(VathiDbError::Authentication)
    ));
    let _ = std::fs::remove_file(file);
}

#[test]
fn an_empty_tree_proves_nothing_is_there() {
    let tree = BTree::new(3);
    let root = tree.root_hash();
    assert_eq!(
        tree.prove_key(b"pooja")
            .verify_key(&root, b"pooja")
            .unwrap(),
        None
    );
    let file = path("empty");
    tree.write_pages(&file).unwrap();
    let disk = DiskTree::open(&file).unwrap();
    assert!(disk.is_empty().unwrap());
    assert_eq!(disk.get(b"pooja").unwrap(), None);
    let _ = std::fs::remove_file(file);
}

#[test]
fn a_forged_entry_count_in_the_footer_is_ignored() {
    let tree = sample();
    let file = path("count");
    let root = tree.write_pages(&file).unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    // The count is the 8 bytes before the file length and the end marker.
    let last = bytes.len() - 17;
    for forged in [bytes[last] ^ 1, 0] {
        bytes[last] = forged;
        bytes[last - 7..last].fill(0);
        std::fs::write(&file, &bytes).unwrap();
        let disk = DiskTree::open_expecting(&file, &root).unwrap();
        assert_eq!(disk.len().unwrap(), tree.len() as u64);
        assert!(!disk.is_empty().unwrap());
    }
    let _ = std::fs::remove_file(file);
}
