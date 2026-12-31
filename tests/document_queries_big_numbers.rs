//! Whole numbers above 2^53 filter and sort exactly, with or without a field index.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::json;
use vathidb::Store;
use vathidb::query::{Filter, Order, Query};

const LOW: u64 = 9_007_199_254_740_992;

/// A store holding `pooja` with balance 2^53 and `gosika` with balance 2^53 + 1.
fn accounts(name: &str, index: bool) -> Store {
    let path = tmp(name);
    let _ = std::fs::remove_file(&path);
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    if index {
        s.create_index("accounts", "balance").unwrap();
    }
    for (key, balance) in [("pooja", LOW), ("gosika", LOW + 1)] {
        let doc = json!({ "balance": balance }).to_string();
        s.insert(&me, "accounts", key, doc.as_bytes()).unwrap();
    }
    s
}

fn keys(s: &Store, q: Query) -> Vec<String> {
    s.find(&q).unwrap().into_iter().map(|r| r.key).collect()
}

#[test]
fn large_whole_numbers_filter_and_sort_exactly() {
    for index in [false, true] {
        let s = accounts(&format!("big-numbers-{index}"), index);
        let f = |filter| keys(&s, Query::new("accounts").filter(filter));
        let b = || "balance".to_owned();
        assert_eq!(f(Filter::Gt(b(), json!(LOW))), ["gosika"], "index {index}");
        assert_eq!(
            f(Filter::Lt(b(), json!(LOW + 1))),
            ["pooja"],
            "index {index}"
        );
        assert_eq!(
            f(Filter::Eq(b(), json!(LOW + 1))),
            ["gosika"],
            "index {index}"
        );
        let sorted = keys(&s, Query::new("accounts").sort("balance", Order::Ascending));
        assert_eq!(sorted, ["pooja", "gosika"], "index {index}");
    }
}
