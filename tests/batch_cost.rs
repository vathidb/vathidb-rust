//! An empty batch writes nothing, so its cost does not grow with the database.

mod common;

use std::time::{Duration, Instant};

use common::{PASSWORD, tmp};
use vathidb::Store;

const DOCS: usize = 1000;

/// The fastest of 50 empty batches.
fn empty_batches(s: &mut Store) -> Duration {
    (0..50)
        .map(|_| {
            let start = Instant::now();
            s.batch(|_| Ok(())).unwrap();
            start.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
fn a_batch_costs_the_same_on_a_small_and_a_large_database() {
    let mut small = common::open(tmp("perf-small"), PASSWORD).unwrap();
    let mut large = common::open(tmp("perf-large"), PASSWORD).unwrap();
    let pooja = large.owner_identity();
    large
        .batch(|b| {
            for i in 0..DOCS {
                b.insert(&pooja, "people", &format!("p{i:06}"), b"Pooja Gosika")?;
            }
            Ok(())
        })
        .unwrap();
    let (base, big) = (empty_batches(&mut small), empty_batches(&mut large));
    assert!(
        big < base + Duration::from_micros(500),
        "empty batch: {base:?} on an empty database, {big:?} with {DOCS} documents"
    );
}
