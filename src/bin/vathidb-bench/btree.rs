//! Authenticated B+ tree costs: insert, writing a page file, and lookups and proofs read from
//! the file one node at a time.

use std::hint::black_box;
use std::ops::Bound;
use std::time::Instant;

use vathidb::btree::{BTree, DiskTree, Proof};

use crate::stats::{Row, XorShift, measure};

const ORDER: usize = 64;
const LOOKUPS: usize = 10_000;

/// Results plus `#` notes (file size, proof size).
pub fn run(keys: usize) -> (Vec<Row>, Vec<String>) {
    // Fibonacci hashing spreads the keys over all 64 bits.
    let key = |i: u64| i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes();
    let mut tree = BTree::new(ORDER);
    let inserts = measure(keys, |i| {
        tree.insert(&key(i as u64), i as u64);
    });
    let path = std::env::temp_dir().join(format!("vathidb-bench-bt-{}", std::process::id()));
    let start = Instant::now();
    let root = tree.write_pages(&path).expect("write");
    let write = vec![start.elapsed()];
    drop(tree);
    let disk = DiskTree::open_expecting(&path, &root).expect("open");
    let mut rng = XorShift(0x5eed);
    let mut pick = || key(rng.next() % keys as u64);
    let gets = measure(LOOKUPS, |_| {
        black_box(disk.get(&pick()).expect("get"));
    });
    let mut proof_bytes = 0;
    let proofs = measure(LOOKUPS, |_| {
        let k = pick();
        let proof = disk.prove_key(&k).expect("prove");
        proof_bytes = size(&proof);
        black_box(proof.verify_key(&root, &k).expect("verify"));
    });
    let range = measure(100, |_| {
        let k = pick();
        let end = [k[0], k[1], 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let (s, e) = (Bound::Included(&k[..2]), Bound::Excluded(&end[..]));
        black_box(disk.range(s, e).expect("range"));
    });
    let bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
    let _ = std::fs::remove_file(&path);
    let rows = vec![
        row("insert (memory)", keys, inserts),
        row("write page file", keys, write),
        row("get (page file)", keys, gets),
        row("prove + verify key", keys, proofs),
        row("range (keys sharing 2 bytes)", keys, range),
    ];
    let notes = vec![
        format!("# btree: {keys} keys, order {ORDER}, page file {bytes} bytes"),
        format!("# btree: one point proof is about {proof_bytes} bytes"),
    ];
    (rows, notes)
}

/// Bytes a proof would take with each key, value and hash written once.
fn size(p: &Proof) -> usize {
    match p {
        Proof::Leaf { keys, vals } => {
            keys.iter().map(|k| 4 + k.len()).sum::<usize>() + 8 * vals.len()
        }
        Proof::Internal { keys, children } => {
            keys.iter().map(|k| 4 + k.len()).sum::<usize>()
                + children.iter().map(size).sum::<usize>()
        }
        Proof::Hash(_) => 32,
    }
}

fn row(name: &str, keys: usize, samples: Vec<std::time::Duration>) -> Row {
    Row {
        group: "btree",
        name: name.into(),
        bytes: keys,
        samples,
    }
}
