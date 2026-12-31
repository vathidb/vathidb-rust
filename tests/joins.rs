//! JOIN and LEFT JOIN across collections, from SQL and from the builder.

mod common;

use common::{PASSWORD, docs, open, tmp};
use serde_json::json;
use vathidb::VathiDbError;
use vathidb::query::{Join, Order, Query};

fn shop(name: &str) -> vathidb::Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    let docs = [
        (
            "people",
            "pooja",
            json!({"name": "Pooja Gosika", "city": "hyd"}),
        ),
        (
            "people",
            "pooja-r2",
            json!({"name": "Pooja R2", "city": "chn"}),
        ),
        (
            "people",
            "gosika-a",
            json!({"name": "Gosika A", "city": "hyd"}),
        ),
        ("orders", "o1", json!({"person": "pooja", "total": 120})),
        ("orders", "o2", json!({"person": "pooja", "total": 80.5})),
        ("orders", "o3", json!({"person": "pooja-r2", "total": 40})),
        ("orders", "o4", json!({"person": "nobody", "total": 9})),
        ("cities", "c1", json!({"code": "hyd", "name": "Hyderabad"})),
    ];
    for (c, k, d) in docs {
        s.insert(&pooja, c, k, d.to_string().as_bytes()).unwrap();
    }
    s
}

#[test]
fn inner_join_pairs_each_order_with_its_person() {
    let s = shop("join-inner");
    let rows = s
        .sql(
            "SELECT p.name, o.total FROM people p JOIN orders o ON o.person = p._key \
              ORDER BY o.total DESC",
        )
        .unwrap();
    assert_eq!(
        rows.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
        ["pooja\to1", "pooja\to2", "pooja-r2\to3"]
    );
    assert_eq!(
        docs(rows),
        [
            json!({"p": {"name": "Pooja Gosika"}, "o": {"total": 120}}),
            json!({"p": {"name": "Pooja Gosika"}, "o": {"total": 80.5}}),
            json!({"p": {"name": "Pooja R2"}, "o": {"total": 40}}),
        ]
    );
}

#[test]
fn left_join_keeps_people_without_orders_and_chains() {
    let s = shop("join-left");
    let sql = "SELECT people.name, orders.total, cities.name FROM people \
               LEFT JOIN orders ON people._key = orders.person \
               LEFT OUTER JOIN cities ON cities.code = people.city \
               WHERE people.city = 'hyd'";
    assert_eq!(
        docs(s.sql(sql).unwrap()),
        [
            json!({"people": {"name": "Gosika A"}, "cities": {"name": "Hyderabad"}}),
            json!({"people": {"name": "Pooja Gosika"}, "orders": {"total": 120},
                   "cities": {"name": "Hyderabad"}}),
            json!({"people": {"name": "Pooja Gosika"}, "orders": {"total": 80.5},
                   "cities": {"name": "Hyderabad"}}),
        ]
    );
}

#[test]
fn joins_group_and_match_the_builder() {
    let sql = "SELECT p.name, COUNT(*) AS n, SUM(o.total) AS spent FROM people AS p \
               INNER JOIN orders AS o ON p._key = o.person GROUP BY p.name ORDER BY spent DESC";
    let built = Query::new("people")
        .named("p")
        .join(Join::inner("orders", "p._key", "person").named("o"))
        .group_by(&["p.name"])
        .aggregate(vathidb::query::Aggregate::new(vathidb::query::Func::Count, None).named("n"))
        .aggregate(
            vathidb::query::Aggregate::new(vathidb::query::Func::Sum, Some("o.total"))
                .named("spent"),
        )
        .sort("spent", Order::Descending);
    assert_eq!(Query::sql(sql).unwrap(), built);
    assert_eq!(
        docs(shop("join-group").find(&built).unwrap()),
        [
            json!({"p": {"name": "Pooja Gosika"}, "n": 2, "spent": 200.5}),
            json!({"p": {"name": "Pooja R2"}, "n": 1, "spent": 40}),
        ]
    );
}

#[test]
fn numbers_meet_by_value_and_null_meets_nothing() {
    let mut s = open(tmp("join-values"), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for (c, k, d) in [
        ("a", "1", json!({"v": 1})),
        ("a", "2", json!({"v": null})),
        ("b", "x", json!({"v": 1.0})),
        ("b", "y", json!({"v": null})),
        ("b", "z", json!({"v": "1"})),
    ] {
        s.insert(&pooja, c, k, d.to_string().as_bytes()).unwrap();
    }
    let keys: Vec<String> = s
        .sql("SELECT * FROM a JOIN b ON a.v = b.v")
        .unwrap()
        .into_iter()
        .map(|r| r.key)
        .collect();
    assert_eq!(keys, ["1\tx"]);
}

#[test]
fn bad_joins_are_refused() {
    for sql in [
        "SELECT * FROM a JOIN b",
        "SELECT * FROM a JOIN b ON a.x",
        "SELECT * FROM a JOIN b ON a.x < b.y",
        "SELECT * FROM a JOIN b ON a.x = c.y",
        "SELECT * FROM a JOIN b ON b.x = b.y",
        "SELECT * FROM a JOIN a ON a.x = a.y",
        "SELECT * FROM a LEFT b ON a.x = b.y",
        "SELECT * FROM a INNER b ON a.x = b.y",
    ] {
        let err = Query::sql(sql).unwrap_err();
        assert!(matches!(err, VathiDbError::InvalidQuery(_)), "{sql}: {err}");
    }
}
