//! Key memory stays locked while any store whose keys share the page is still open.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use common::{PASSWORD, tmp};

#[test]
fn closing_one_of_several_open_stores_does_not_panic() {
    let mut stores: Vec<_> = (0..16)
        .map(|i| common::open(tmp(&format!("memlock-pooja-{i}")), PASSWORD).unwrap())
        .collect();
    let mut panics = 0;
    let mut close = |s| panics += catch_unwind(AssertUnwindSafe(|| drop(s))).is_err() as usize;
    // Close every other store, then write with and close the rest, one at a time.
    for i in (0..stores.len()).rev().step_by(2) {
        close(stores.remove(i));
    }
    while let Some(mut s) = stores.pop() {
        let pooja = s.owner_identity();
        s.put(&pooja, b"from Pooja").unwrap();
        close(s);
    }
    assert_eq!(panics, 0, "closing a store panicked");
}
