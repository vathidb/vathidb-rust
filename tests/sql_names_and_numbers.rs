//! SQL names as SQL spells them, joins on `_key`, unsupported joins refused, exact numbers and
//! sums, and output names that never silently replace each other.

mod common;

use common::{PASSWORD, docs, open, tmp};
use serde_json::{Value, json};
use vathidb::Store;
use vathidb::query::{Filter, Query};

fn shop(name: &str) -> Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    let rows = [
        (
            "users",
            "pooja",
            json!({"name": "Pooja Gosika", "age": 30, "count": 7}),
        ),
        (
            "users",
            "pooja-r2",
            json!({"name": "Pooja R2", "age": 20, "count": 9}),
        ),
        ("orders", "o1", json!({"user": "pooja", "item": "book"})),
        ("hr.people", "p1", json!({"name": "Pooja"})),
        ("shop.orders", "s1", json!({"person": "p1", "item": "book"})),
    ];
    for (c, k, d) in rows {
        s.insert(&pooja, c, k, d.to_string().as_bytes()).unwrap();
    }
    s
}

fn keys(s: &Store, sql: &str) -> Vec<String> {
    s.sql(sql).unwrap().into_iter().map(|r| r.key).collect()
}

fn refused(s: &Store, sql: &str) -> String {
    s.sql(sql).expect_err("refused").to_string()
}

#[test]
fn a_join_on_the_joined_collections_key_matches() {
    let s = shop("sql-join-key");
    let sql = "SELECT * FROM orders o JOIN users u ON o.user = u._key";
    assert_eq!(keys(&s, sql), ["o1\tpooja"]);
    let left = s.sql(&sql.replace("JOIN", "LEFT JOIN")).unwrap();
    assert_eq!(left[0].doc["u"]["name"], "Pooja Gosika");
}

#[test]
fn unsupported_joins_are_refused_not_run_as_inner_joins() {
    let s = shop("sql-right-join");
    for kind in ["RIGHT", "FULL", "CROSS", "NATURAL"] {
        let sql = format!("SELECT * FROM users {kind} JOIN orders ON orders.user = users._key");
        assert!(refused(&s, &sql).contains("not supported"), "{kind}");
    }
}

#[test]
fn one_collection_takes_either_spelling() {
    let s = shop("sql-spelling");
    for sql in [
        "SELECT * FROM users u WHERE age > 25",
        "SELECT * FROM users u WHERE u.age > 25",
        "SELECT * FROM users WHERE users.age > 25",
        "SELECT * FROM users WHERE age > 25",
    ] {
        assert_eq!(keys(&s, sql), ["pooja"], "{sql}");
    }
    let rows = s
        .sql("SELECT name FROM users u WHERE users.age > 25")
        .unwrap();
    assert_eq!(docs(rows), [json!({"u": {"name": "Pooja Gosika"}})]);
}

#[test]
fn a_join_path_naming_no_collection_in_from_is_refused() {
    let s = shop("sql-unknown-name");
    let sql = "SELECT * FROM users u JOIN orders o ON o.user = users._key";
    assert!(refused(&s, sql).contains("names none of"));
}

#[test]
fn a_dotted_collection_must_be_named_to_join() {
    let s = shop("sql-dotted");
    let sql = "SELECT * FROM hr.people JOIN shop.orders o ON hr.people._key = o.person";
    assert!(refused(&s, sql).contains("name it with AS"));
    let named = "SELECT * FROM hr.people p JOIN shop.orders o ON p._key = o.person";
    assert_eq!(keys(&s, named), ["p1\ts1"]);
}

#[test]
fn output_fields_with_one_name_are_refused() {
    let s = shop("sql-clash");
    let sql = "SELECT count, COUNT(*) FROM users GROUP BY count";
    assert!(refused(&s, sql).contains("rename one with AS"));
    let named = "SELECT count, COUNT(*) AS n FROM users GROUP BY count ORDER BY count";
    assert_eq!(s.sql(named).unwrap()[0].doc, json!({"count": 7, "n": 1}));
}

#[test]
fn a_whole_number_sum_is_exact_in_any_order() {
    let mut s = open(tmp("sql-sum"), PASSWORD).unwrap();
    let me = s.owner_identity();
    for (k, v) in [
        ("a", json!(9223372036854775806i64)),
        ("b", json!(5)),
        ("c", json!(-5)),
    ] {
        s.insert(&me, "n", k, json!({ "v": v }).to_string().as_bytes())
            .unwrap();
    }
    let rows = s.sql("SELECT SUM(v) AS total FROM n").unwrap();
    assert_eq!(rows[0].doc["total"], json!(9223372036854775806i64));
}

#[test]
fn a_long_number_comes_back_exactly_and_is_found_by_its_value() {
    let mut s = open(tmp("sql-float"), PASSWORD).unwrap();
    let me = s.owner_identity();
    s.insert(&me, "m", "x", br#"{"v":97.42447372584027}"#)
        .unwrap();
    let rows = s.sql("SELECT v FROM m").unwrap();
    assert_eq!(rows[0].doc["v"].as_f64(), Some(97.42447372584027));
    let q = Query::new("m").filter(Filter::Eq("v".into(), Value::from(97.42447372584027)));
    assert_eq!(s.find(&q).unwrap().len(), 1);
}
