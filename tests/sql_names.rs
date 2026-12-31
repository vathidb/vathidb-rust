//! SQL and query names: sorting by an aggregate, clashing output names, joined fields, `_key`, empty sums.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::{Value, json};
use vathidb::store::Store;

fn store(name: &str, coll: &str, docs: &[(&str, Value)]) -> Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let owner = s.owner_identity();
    for (key, doc) in docs {
        s.insert(&owner, coll, key, doc.to_string().as_bytes())
            .unwrap();
    }
    s
}

fn docs(s: &Store, sql: &str) -> Vec<Value> {
    s.sql(sql).unwrap().into_iter().map(|r| r.doc).collect()
}

fn people() -> Vec<(&'static str, Value)> {
    vec![
        ("p1", json!({"name": "Pooja", "city": "A", "age": 30})),
        (
            "p2",
            json!({"name": "Pooja Gosika", "city": "B", "age": 40}),
        ),
        ("p3", json!({"name": "gosika", "city": "B", "age": 50})),
    ]
}

#[test]
fn order_by_aggregate_with_short_name() {
    let s = store("sqln-ord-alias", "users", &people());
    let plain = docs(
        &s,
        "SELECT city, COUNT(*) AS n FROM users GROUP BY city ORDER BY n DESC",
    );
    let named = docs(
        &s,
        "SELECT city, COUNT(*) AS n FROM users u GROUP BY city ORDER BY n DESC",
    );
    println!("plain {plain:?}\nnamed {named:?}");
    assert_eq!(plain[0]["n"], json!(2));
    assert_eq!(named[0]["n"], json!(2));
}

#[test]
fn group_output_prefix_collision() {
    let s = store(
        "sqln-prefix",
        "t",
        &[
            ("p1", json!({"a": {"b": 1}})),
            ("p2", json!({"a": {"b": 2}})),
        ],
    );
    let err = s
        .sql("SELECT a.b, COUNT(*) AS a FROM t GROUP BY a.b")
        .unwrap_err();
    assert!(err.to_string().contains("clash"), "{err}");
    let q = vathidb::query::Query::new("t")
        .group_by(&["a.b"])
        .aggregate(vathidb::query::Aggregate::new(vathidb::query::Func::Count, None).named("a"));
    assert!(s.find(&q).is_err(), "the builder is checked too");
}

#[test]
fn group_by_parent_and_child() {
    let s = store(
        "sqln-parent",
        "t",
        &[
            ("p1", json!({"a": {"b": 1}})),
            ("p2", json!({"a": {"b": 2}})),
        ],
    );
    let r = s.sql("SELECT a, a.b, COUNT(*) FROM t GROUP BY a, a.b");
    println!("{r:?}");
}

#[test]
fn select_named_field_in_group_by() {
    let s = store("sqln-selgrp", "users", &people());
    let r = s.sql("SELECT u.city, COUNT(*) FROM users u GROUP BY city");
    println!("{r:?}");
    let r2 = s.sql("SELECT city, COUNT(*) FROM users GROUP BY users.city");
    println!("{r2:?}");
    assert!(r.is_ok() && r2.is_ok());
}

#[test]
fn join_where_without_name() {
    let s0 = store("sqln-joinwhere", "users", &people());
    let mut s = s0;
    let owner = s.owner_identity();
    s.insert(
        &owner,
        "orders",
        "o1",
        json!({"user": "p1", "total": 500}).to_string().as_bytes(),
    )
    .unwrap();
    s.insert(
        &owner,
        "orders",
        "o2",
        json!({"user": "p2", "total": 5}).to_string().as_bytes(),
    )
    .unwrap();
    let q = docs(
        &s,
        "SELECT * FROM users u JOIN orders o ON o.user = u._key WHERE o.total > 100",
    );
    assert_eq!(q.len(), 1);
    for sql in [
        "SELECT * FROM users u JOIN orders o ON o.user = u._key WHERE total > 100",
        "SELECT * FROM users u JOIN orders o ON o.user = u._key WHERE total != 500",
        "SELECT * FROM users u JOIN orders o ON o.user = u._key ORDER BY total",
    ] {
        let err = s.sql(sql).unwrap_err();
        assert!(
            err.to_string().contains("names none of u, o"),
            "{sql}: {err}"
        );
    }
}

#[test]
fn key_without_name() {
    let s = store("sqln-key", "users", &people());
    let a = docs(&s, "SELECT * FROM users u WHERE u._key = 'p1'");
    let b = docs(&s, "SELECT * FROM users WHERE users._key = 'p1'");
    let c = docs(&s, "SELECT * FROM users WHERE _key = 'p1'");
    println!("{} {} {}", a.len(), b.len(), c.len());
    assert_eq!((a.len(), b.len(), c.len()), (1, 1, 1));
}

#[test]
fn misc() {
    let s = store("sqln-misc", "users", &people());
    for q in [
        "SELECT * FROM users EXCEPT",
        "SELECT * FROM users WHERE age = null",
        "SELECT SUM(age) FROM users WHERE age > 1000",
        "SELECT MAX(name) FROM users",
        "SELECT * FROM users LIMIT 1 OFFSET 1",
        "SELECT * FROM users OFFSET 1",
        "SELECT name FROM users WHERE NOT age > 35",
        "SELECT \"name\" FROM users WHERE \"age\" > 35",
        "SELECT * FROM users WHERE name LIKE 'Pooja%'",
        "SELECT * FROM users WHERE name LIKE '%'",
        "SELECT COUNT(*) FROM users u",
        "SELECT u.name FROM users u ORDER BY u.age DESC LIMIT 1",
        "SELECT * FROM users WHERE age > -1e400",
        "SELECT * FROM users WHERE age < 1e999",
    ] {
        println!(
            "{q}\n  => {:?}",
            s.sql(q)
                .map(|r| r.into_iter().map(|r| (r.key, r.doc)).collect::<Vec<_>>())
        );
    }
}

fn values() -> Vec<Value> {
    let mut v: Vec<Value> = vec![
        json!(0),
        json!(-0.0),
        json!(1),
        json!(1.0),
        json!(1.5),
        json!(-1),
        json!(-1.5),
        json!(9007199254740991i64),
        json!(9007199254740992i64),
        json!(9007199254740993i64),
        json!(9007199254740992.0),
        json!(9007199254740994.0),
        json!(-9007199254740993i64),
        json!(i64::MAX),
        json!(i64::MIN),
        json!(u64::MAX),
        json!(9223372036854775808u64),
        json!(1e19),
        json!(1.8446744073709552e19),
        json!(1e300),
        json!(-1e300),
        json!(0.1),
        json!(""),
        json!("a"),
        json!("a\u{0}"),
        json!("a\u{0}b"),
        json!("ab"),
        json!("b"),
        json!("\u{ff}"),
        json!("é"),
        json!(true),
        json!(false),
        Value::Null,
        json!([1]),
        json!({"x":1}),
    ];
    v.push(json!("Pooja"));
    v
}

fn lit(v: &Value) -> Option<String> {
    Some(match v {
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        _ => return None,
    })
}

#[test]
fn index_matches_full_scan() {
    let vals = values();
    let mut d: Vec<(String, Value)> = vals
        .iter()
        .enumerate()
        .map(|(i, v)| (format!("k{i:03}"), json!({"v": v})))
        .collect();
    d.push(("kmissing".into(), json!({"w": 1})));
    let refs: Vec<(&str, Value)> = d.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    let mut s = store("sqln-index-diff", "t", &refs);
    let mut queries = Vec::new();
    for v in &vals {
        let Some(l) = lit(v) else { continue };
        for op in ["=", "<", "<=", ">", ">=", "!="] {
            queries.push(format!("SELECT * FROM t WHERE v {op} {l}"));
            queries.push(format!("SELECT * FROM t x WHERE x.v {op} {l}"));
        }
        if let Value::String(p) = v
            && !p.contains(['%', '_'])
        {
            queries.push(format!(
                "SELECT * FROM t WHERE v LIKE '{}%'",
                p.replace('\'', "''")
            ));
        }
    }
    let run = |s: &Store| -> Vec<Vec<String>> {
        queries
            .iter()
            .map(|q| s.sql(q).unwrap().into_iter().map(|r| r.key).collect())
            .collect()
    };
    let before = run(&s);
    s.create_index("t", "v").unwrap();
    let after = run(&s);
    let mut bad = 0;
    for ((q, b), a) in queries.iter().zip(&before).zip(&after) {
        if a != b {
            bad += 1;
            println!("{q}\n  scan {b:?}\n  index {a:?}");
        }
    }
    assert_eq!(bad, 0);
}

#[test]
fn sum_of_no_rows() {
    let s = store("sqln-sum0", "users", &people());
    let r = docs(
        &s,
        "SELECT SUM(age), AVG(age), MAX(age) FROM users WHERE age > 1000",
    );
    println!("{r:?}");
    assert_eq!(r[0]["sum_age"], Value::Null);
}

#[test]
fn left_join_count_unmatched() {
    let mut s = store("sqln-lj", "users", &people());
    let owner = s.owner_identity();
    s.insert(
        &owner,
        "orders",
        "o1",
        json!({"user": "p1"}).to_string().as_bytes(),
    )
    .unwrap();
    let r = docs(
        &s,
        "SELECT u.city, COUNT(o._key) AS n FROM users u LEFT JOIN orders o ON o.user = u._key GROUP BY u.city ORDER BY n DESC",
    );
    println!("{r:?}");
    assert_eq!(r[0]["n"], json!(1));
}
