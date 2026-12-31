//! Queries over JSON documents: filters, sorting, picked fields and paging.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::json;
use vathidb::Store;
use vathidb::query::{Filter, Order, Query};

/// Pooja's team, plus one document that is not JSON.
fn team(name: &str) -> Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    let people = [
        (
            "pooja",
            json!({"name": "Pooja Gosika", "age": 31, "city": {"name": "Hyderabad"}, "admin": true}),
        ),
        (
            "pooja-r2",
            json!({"name": "Pooja R2", "age": 27, "city": {"name": "Pune"}}),
        ),
        (
            "gosika-a",
            json!({"name": "Gosika A", "age": 35, "city": {"name": "Hyderabad"}}),
        ),
        (
            "gosika-k",
            json!({"name": "Gosika K", "city": {"name": "Chennai"}}),
        ),
    ];
    for (key, doc) in people {
        s.insert(&pooja, "people", key, doc.to_string().as_bytes())
            .unwrap();
    }
    s.insert(&pooja, "people", "raw", b"not json").unwrap();
    s
}

fn keys(rows: &[vathidb::query::Row]) -> Vec<&str> {
    rows.iter().map(|r| r.key.as_str()).collect()
}

#[test]
fn filters_on_nested_fields_and_ranges() {
    let s = team("query-filter");
    let q = Query::new("people")
        .filter(Filter::Eq("city.name".into(), json!("Hyderabad")))
        .filter(Filter::Gte("age".into(), json!(30)));
    assert_eq!(keys(&s.find(&q).unwrap()), ["gosika-a", "pooja"]);
    let young = Query::new("people").filter(Filter::Lt("age".into(), json!(30)));
    assert_eq!(keys(&s.find(&young).unwrap()), ["pooja-r2"]);
    let no_age = Query::new("people").filter(Filter::Not(Box::new(Filter::Exists("age".into()))));
    assert_eq!(keys(&s.find(&no_age).unwrap()), ["gosika-k"]);
}

#[test]
fn any_not_and_prefix_combine() {
    let s = team("query-combine");
    let q = Query::new("people").filter(Filter::Any(vec![
        Filter::StartsWith("name".into(), "Pooja".into()),
        Filter::Eq("city.name".into(), json!("Pune")),
    ]));
    assert_eq!(keys(&s.find(&q).unwrap()), ["pooja", "pooja-r2"]);
    let not_admin = Query::new("people").filter(Filter::Ne("admin".into(), json!(true)));
    assert_eq!(
        keys(&s.find(&not_admin).unwrap()),
        ["gosika-a", "gosika-k", "pooja-r2"]
    );
}

#[test]
fn sorts_pages_and_picks_fields() {
    let s = team("query-sort");
    let q = Query::new("people")
        .sort("age", Order::Descending)
        .select(&["name", "city.name"])
        .skip(1)
        .limit(2);
    let rows = s.find(&q).unwrap();
    // Missing ages sort last; Gosika A (35) is skipped.
    assert_eq!(keys(&rows), ["pooja", "pooja-r2"]);
    assert_eq!(
        rows[0].doc,
        json!({"name": "Pooja Gosika", "city": {"name": "Hyderabad"}})
    );
}

#[test]
fn a_query_on_an_earlier_view_sees_old_versions() {
    let mut s = team("query-as-of");
    let before = s.len() as u64;
    let pooja = s.owner_identity();
    s.update(
        &pooja,
        "people",
        "pooja-r2",
        br#"{"name": "Pooja R2", "age": 40}"#,
    )
    .unwrap();
    s.delete(&pooja, "people", "gosika-a").unwrap();
    let old = Query::new("people").filter(Filter::Gt("age".into(), json!(30)));
    assert_eq!(
        keys(&s.as_of(before).unwrap().find(&old).unwrap()),
        ["gosika-a", "pooja"]
    );
    assert_eq!(keys(&s.find(&old).unwrap()), ["pooja", "pooja-r2"]);
}

#[test]
fn an_unknown_collection_returns_nothing() {
    let s = team("query-empty");
    assert!(s.find(&Query::new("nobody")).unwrap().is_empty());
}
