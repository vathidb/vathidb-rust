//! Random B+ tree operations must match the standard ordered map and keep every invariant.

#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use vathidb::btree::BTree;

fuzz_target!(|data: &[u8]| {
    let Some((&order, mut rest)) = data.split_first() else {
        return;
    };
    let mut tree = BTree::new(3 + (order % 6) as usize);
    let mut model = BTreeMap::new();
    while let [op, a, b, tail @ ..] = rest {
        let key = vec![*a % 16, *b % 4];
        match op % 3 {
            0 => assert_eq!(
                tree.insert(&key, u64::from(*op)),
                model.insert(key, u64::from(*op))
            ),
            1 => assert_eq!(tree.remove(&key), model.remove(&key)),
            _ => assert_eq!(tree.get(&key), model.get(&key).copied()),
        }
        tree.check_invariants().unwrap();
        rest = tail;
    }
    let got: Vec<_> = tree.iter().map(|(k, v)| (k.to_vec(), v)).collect();
    assert_eq!(got, model.into_iter().collect::<Vec<_>>());
});
