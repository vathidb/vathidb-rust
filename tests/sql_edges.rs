//! SQL edge cases: numbers in two spellings, large whole numbers, aliases, and deep nesting.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::{Value, json};
use vathidb::query::Query;
use vathidb::store::Store;

fn store(name: &str, people: &[(&str, Value)]) -> Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let owner = s.owner_identity();
    for (key, doc) in people {
        s.insert(&owner, "people", key, doc.to_string().as_bytes())
            .unwrap();
    }
    s
}

fn keys(s: &Store, sql: &str) -> Vec<String> {
    s.sql(sql).unwrap().into_iter().map(|r| r.key).collect()
}

#[test]
fn equal_matches_the_same_number_written_with_a_fraction() {
    let s = store(
        "sql-eq",
        &[
            ("pooja", json!({"age": 1.0})),
            ("gosika", json!({"age": 1})),
        ],
    );
    assert_eq!(
        keys(&s, "SELECT * FROM people WHERE age >= 1 AND age <= 1").len(),
        2
    );
    assert_eq!(keys(&s, "SELECT * FROM people WHERE age = 1").len(), 2);
    assert_eq!(keys(&s, "SELECT * FROM people WHERE age = 1.0").len(), 2);
    assert!(keys(&s, "SELECT * FROM people WHERE age != 1").is_empty());
    let groups = s
        .sql("SELECT age, COUNT(*) AS n FROM people GROUP BY age")
        .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].doc["n"], json!(2));
}

#[test]
fn join_does_not_match_different_large_numbers() {
    let s = store(
        "sql-join-big",
        &[
            ("pooja", json!({"id": 9007199254740992u64})),
            ("gosika", json!({"id": 9007199254740993u64})),
        ],
    );
    let rows = s
        .sql("SELECT a.id FROM people a JOIN people b ON a.id = b.id")
        .unwrap();
    assert_eq!(rows.len(), 2);
}

#[test]
fn alias_without_a_join_resolves_its_fields() {
    let s = store("sql-alias", &[("pooja", json!({"name": "Pooja Gosika"}))]);
    assert_eq!(
        keys(&s, "SELECT * FROM people p WHERE p.name = 'Pooja Gosika'"),
        ["pooja"]
    );
    let rows = s.sql("SELECT p.name FROM people p").unwrap();
    assert_eq!(rows[0].doc, json!({"p": {"name": "Pooja Gosika"}}));
    // Without an alias, fields are read straight from the document as before.
    assert_eq!(
        keys(&s, "SELECT * FROM people WHERE name = 'Pooja Gosika'"),
        ["pooja"]
    );
}

#[test]
fn deep_nesting_is_refused_not_a_crash() {
    let n = 10_000;
    let parens = format!(
        "SELECT * FROM people WHERE {}name = 'Pooja'{}",
        "(".repeat(n),
        ")".repeat(n)
    );
    assert!(Query::sql(&parens).is_err());
    let nots = format!(
        "SELECT * FROM people WHERE {}name = 'Pooja'",
        "NOT ".repeat(n)
    );
    assert!(Query::sql(&nots).is_err());
    let fine = format!(
        "SELECT * FROM people WHERE {}name = 'Pooja'{}",
        "(".repeat(30),
        ")".repeat(30)
    );
    assert!(Query::sql(&fine).is_ok());
}
