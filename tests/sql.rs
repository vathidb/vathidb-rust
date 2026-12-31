//! The SQL subset parses to the same queries as the builder, and runs on a store.

mod common;

use common::{PASSWORD, docs, open, tmp};
use serde_json::json;
use vathidb::VathiDbError;
use vathidb::query::{Filter, Order, Query};

#[test]
fn sql_builds_the_same_query_as_the_builder() {
    let sql = "select name, city.name FROM people \
               WHERE age >= 30 AND (city.name = 'Hyderabad' OR NOT admin = true) \
               ORDER BY age DESC, name LIMIT 10 OFFSET 2";
    let built = Query::new("people")
        .select(&["name", "city.name"])
        // Each part of a top-level AND is its own filter.
        .filter(Filter::Gte("age".into(), json!(30)))
        .filter(Filter::Any(vec![
            Filter::Eq("city.name".into(), json!("Hyderabad")),
            Filter::Not(Box::new(Filter::Eq("admin".into(), json!(true)))),
        ]))
        .sort("age", Order::Descending)
        .sort("name", Order::Ascending)
        .limit(10)
        .skip(2);
    assert_eq!(Query::sql(sql).unwrap(), built);
}

#[test]
fn values_operators_and_quoting() {
    let q = |w: &str| Query::sql(&format!("SELECT * FROM \"my notes\" WHERE {w}")).unwrap();
    let one = |f: Filter| Query::new("my notes").filter(f);
    assert_eq!(q("a <> -2.5"), one(Filter::Ne("a".into(), json!(-2.5))));
    assert_eq!(
        q("a != 'it''s'"),
        one(Filter::Ne("a".into(), json!("it's")))
    );
    assert_eq!(q("a < 1e3"), one(Filter::Lt("a".into(), json!(1e3))));
    assert_eq!(q("a <= null"), one(Filter::Lte("a".into(), json!(null))));
    assert_eq!(q("a > FALSE"), one(Filter::Gt("a".into(), json!(false))));
    assert_eq!(
        q("\"first name\" LIKE 'Poo%'"),
        one(Filter::StartsWith("first name".into(), "Poo".into()))
    );
    assert_eq!(
        q("name = 'పూజ'"),
        one(Filter::Eq("name".into(), json!("పూజ")))
    );
}

#[test]
fn bad_sql_is_refused_with_a_reason() {
    for sql in [
        "",
        "SELECT",
        "SELECT * people",
        "SELECT * FROM",
        "SELECT * FROM people WHERE",
        "SELECT * FROM people WHERE age",
        "SELECT * FROM people WHERE age = ",
        "SELECT * FROM people WHERE (age = 1",
        "SELECT * FROM people WHERE name LIKE '%oja'",
        "SELECT * FROM people WHERE name LIKE 'P_oja%'",
        "SELECT * FROM people WHERE name = 'open",
        "SELECT * FROM people LIMIT -1",
        "SELECT * FROM people LIMIT 1.5",
        "SELECT * FROM people ORDER age",
        "SELECT * FROM people; DROP people",
        "SELECT * FROM people WHERE a = 1 extra",
    ] {
        let err = Query::sql(sql).unwrap_err();
        assert!(matches!(err, VathiDbError::InvalidQuery(_)), "{sql}: {err}");
    }
}

#[test]
fn sql_runs_on_a_store_and_on_an_earlier_view() {
    let mut s = open(tmp("sql-run"), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for (k, d) in [
        ("pooja", json!({"name": "Pooja Gosika", "age": 31})),
        ("pooja-r2", json!({"name": "Pooja R2", "age": 27})),
        ("gosika-a", json!({"name": "Gosika A", "age": 35})),
    ] {
        s.insert(&pooja, "people", k, d.to_string().as_bytes())
            .unwrap();
    }
    let before = s.len() as u64;
    s.update(
        &pooja,
        "people",
        "pooja-r2",
        br#"{"name": "Pooja R2", "age": 40}"#,
    )
    .unwrap();
    let sql = "SELECT name FROM people WHERE age > 30 ORDER BY age DESC";
    assert_eq!(
        docs(s.sql(sql).unwrap()),
        [
            json!({"name": "Pooja R2"}),
            json!({"name": "Gosika A"}),
            json!({"name": "Pooja Gosika"})
        ]
    );
    assert_eq!(
        docs(s.as_of(before).unwrap().sql(sql).unwrap()),
        [json!({"name": "Gosika A"}), json!({"name": "Pooja Gosika"})]
    );
}

#[test]
fn any_text_parses_or_fails_without_panicking() {
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    let pieces = [
        "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "LIKE", "ORDER", "BY", "LIMIT", "*", ",",
        "(", ")", "=", "<", ">=", "'", "\"", "-", "1", "2.5e", "pooja", "a.b", "%", "పూ", " ",
        "GROUP", "COUNT", "SUM(", "AS", "max", "JOIN", "LEFT", "ON", "p._key",
    ];
    let mut rng = StdRng::seed_from_u64(31);
    for _ in 0..20_000 {
        let n = rng.random_range(0..12);
        let sql: String = (0..n)
            .map(|_| pieces[rng.random_range(0..pieces.len())])
            .collect::<Vec<_>>()
            .join(if rng.random_bool(0.5) { " " } else { "" });
        let _ = Query::sql(&sql);
    }
}
