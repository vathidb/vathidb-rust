//! B+ tree speed: `cargo bench --bench btree`.

use std::ops::Bound;

use criterion::{Criterion, criterion_group, criterion_main};
use vathidb::btree::BTree;

const N: u64 = 100_000;
const ORDER: usize = 64;

/// Keys in a scattered order, so inserts land all over the tree.
fn key(i: u64) -> [u8; 8] {
    i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes()
}

fn filled() -> BTree {
    let mut t = BTree::new(ORDER);
    (0..N).for_each(|i| {
        t.insert(&key(i), i);
    });
    t
}

fn benches(c: &mut Criterion) {
    c.bench_function("insert 100k keys", |b| b.iter(filled));
    let t = filled();
    c.bench_function("get (100k keys)", |b| b.iter(|| t.get(&key(N / 2))));
    c.bench_function("range scan 1000 keys (100k keys)", |b| {
        b.iter(|| {
            t.range(Bound::Unbounded, Bound::Unbounded)
                .take(1000)
                .count()
        })
    });
}

criterion_group! {
    name = btree;
    config = Criterion::default().sample_size(10);
    targets = benches
}
criterion_main!(btree);
