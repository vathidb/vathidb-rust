//! A query through a field index returns exactly what a full scan returns.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::{Value, json};
use vathidb::Store;
use vathidb::query::{Filter, Query};

/// Keys a full scan finds for `filter`, in key order.
fn scan(s: &Store, collection: &str, filter: &Filter) -> Vec<String> {
    s.keys(collection)
        .into_iter()
        .filter(|k| {
            let body = s.get_doc(collection, k).unwrap();
            serde_json::from_slice::<Value>(&body).is_ok_and(|d| filter.matches(&d))
        })
        .collect()
}

fn found(s: &Store, collection: &str, filter: &Filter) -> Vec<String> {
    let q = Query::new(collection).filter(filter.clone());
    s.find(&q).unwrap().into_iter().map(|r| r.key).collect()
}

fn filters() -> Vec<Filter> {
    let f = |p: &str| p.to_owned();
    let mut out = Vec::new();
    for v in [
        json!(0),
        json!(-0.0),
        json!(30),
        json!(30.5),
        json!("Hyd"),
        json!(true),
    ] {
        out.push(Filter::Eq(f("age"), v.clone()));
        out.push(Filter::Lt(f("age"), v.clone()));
        out.push(Filter::Lte(f("age"), v.clone()));
        out.push(Filter::Gt(f("age"), v.clone()));
        out.push(Filter::Gte(f("age"), v.clone()));
        out.push(Filter::Eq(f("city.name"), v.clone()));
        out.push(Filter::Gt(f("city.name"), v));
    }
    for p in ["", "Hyd", "Pooja\u{0}", "పూ"] {
        out.push(Filter::StartsWith(f("city.name"), p.to_owned()));
    }
    out
}

/// Pooja's documents: numbers, text, mixed kinds, nesting, and one that is not JSON.
fn fill(s: &mut Store) {
    let pooja = s.owner_identity();
    let docs = [
        ("a", json!({"age": 31, "city": {"name": "Hyderabad"}})),
        ("b", json!({"age": 30, "city": {"name": "Pune"}})),
        ("c", json!({"age": 30.5, "city": {"name": "Hyd"}})),
        ("d", json!({"age": "30", "city": {"name": "పూణే"}})),
        (
            "e",
            json!({"age": -0.0, "city": {"name": "Pooja\u{0}Gosika"}}),
        ),
        ("f", json!({"age": true, "city": "flat"})),
        ("g", json!({"name": "Pooja Gosika"})),
        ("h", json!({"age": 0, "city": {"name": ""}})),
    ];
    for (k, d) in docs {
        s.insert(&pooja, "people", k, d.to_string().as_bytes())
            .unwrap();
    }
    s.insert(&pooja, "people", "raw", b"not json").unwrap();
}

fn assert_same(s: &Store) {
    for f in filters() {
        assert_eq!(found(s, "people", &f), scan(s, "people", &f), "{f:?}");
    }
}

#[test]
fn indexed_queries_match_a_full_scan() {
    let mut s = open(tmp("field-index"), PASSWORD).unwrap();
    fill(&mut s);
    s.create_index("people", "age").unwrap();
    s.create_index("people", "city.name").unwrap();
    assert_same(&s);
}

#[test]
fn the_index_follows_updates_deletes_and_new_documents() {
    let mut s = open(tmp("field-index-writes"), PASSWORD).unwrap();
    s.create_index("people", "age").unwrap();
    s.create_index("people", "city.name").unwrap();
    fill(&mut s);
    let pooja = s.owner_identity();
    s.update(&pooja, "people", "a", br#"{"age": 5}"#).unwrap();
    s.update(
        &pooja,
        "people",
        "g",
        br#"{"age": 30, "city": {"name": "Hyd"}}"#,
    )
    .unwrap();
    s.update(&pooja, "people", "c", b"no longer json").unwrap();
    s.delete(&pooja, "people", "b").unwrap();
    s.insert(&pooja, "people", "b", br#"{"age": 99}"#).unwrap();
    assert_same(&s);
}

#[test]
fn a_failed_batch_leaves_the_index_as_it_was() {
    let mut s = open(tmp("field-index-batch"), PASSWORD).unwrap();
    fill(&mut s);
    s.create_index("people", "age").unwrap();
    let pooja = s.owner_identity();
    let failed = s.batch(|b| {
        b.update(&pooja, "people", "a", br#"{"age": 1000}"#)?;
        b.insert(&pooja, "people", "a", b"{}") // Already exists, so the batch fails.
    });
    assert!(failed.is_err());
    assert!(found(&s, "people", &Filter::Eq("age".into(), json!(1000))).is_empty());
    assert_same(&s);
}

#[test]
fn an_earlier_view_ignores_the_index() {
    let mut s = open(tmp("field-index-view"), PASSWORD).unwrap();
    fill(&mut s);
    s.create_index("people", "age").unwrap();
    let before = s.len() as u64;
    let pooja = s.owner_identity();
    s.update(&pooja, "people", "a", br#"{"age": 5}"#).unwrap();
    let q = Query::new("people").filter(Filter::Eq("age".into(), json!(31)));
    let then: Vec<_> = s.as_of(before).unwrap().find(&q).unwrap();
    assert_eq!(then.len(), 1);
    assert!(s.find(&q).unwrap().is_empty());
}

#[test]
fn an_index_on_a_missing_collection_is_empty_and_fills_later() {
    let mut s = open(tmp("field-index-later"), PASSWORD).unwrap();
    s.create_index("people", "age").unwrap();
    s.create_index("people", "age").unwrap();
    assert!(found(&s, "people", &Filter::Gte("age".into(), json!(0))).is_empty());
    fill(&mut s);
    assert_same(&s);
}
