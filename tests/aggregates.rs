//! GROUP BY and aggregates, from SQL and from the builder.

mod common;

use common::{PASSWORD, docs, open, tmp};
use serde_json::json;
use vathidb::VathiDbError;
use vathidb::query::{Aggregate, Func, Order, Query};

fn people(name: &str) -> vathidb::Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for (k, d) in [
        (
            "pooja",
            json!({"name": "Pooja Gosika", "age": 31, "city": "Hyderabad"}),
        ),
        (
            "pooja-r2",
            json!({"name": "Pooja R2", "age": 27, "city": "Hyderabad"}),
        ),
        (
            "gosika-a",
            json!({"name": "Gosika A", "age": 35, "city": "Chennai"}),
        ),
        (
            "pooja-s",
            json!({"name": "Pooja S", "city": "Chennai", "age": null}),
        ),
        ("pooja-r1", json!({"name": "Pooja R1", "age": 2.5})),
    ] {
        s.insert(&pooja, "people", k, d.to_string().as_bytes())
            .unwrap();
    }
    s
}

#[test]
fn group_by_counts_and_sums_each_group() {
    let s = people("agg-group");
    let sql = "SELECT city, COUNT(*), COUNT(age), SUM(age), AVG(age) AS mean, MIN(name), MAX(age) \
               FROM people GROUP BY city ORDER BY count DESC, city";
    assert_eq!(
        docs(s.sql(sql).unwrap()),
        [
            json!({"city": "Chennai", "count": 2, "count_age": 1, "sum_age": 35,
                   "mean": 35.0, "min_name": "Gosika A", "max_age": 35}),
            json!({"city": "Hyderabad", "count": 2, "count_age": 2, "sum_age": 58,
                   "mean": 29.0, "min_name": "Pooja Gosika", "max_age": 31}),
            json!({"city": null, "count": 1, "count_age": 1, "sum_age": 2.5,
                   "mean": 2.5, "min_name": "Pooja R1", "max_age": 2.5}),
        ]
    );
}

#[test]
fn sql_and_builder_agree() {
    let sql = "SELECT city, COUNT(*) AS n FROM people WHERE age > 20 GROUP BY city \
               ORDER BY n DESC LIMIT 1";
    let built = Query::new("people")
        .filter(vathidb::query::Filter::Gt("age".into(), json!(20)))
        .group_by(&["city"])
        .aggregate(Aggregate::new(Func::Count, None).named("n"))
        .sort("n", Order::Descending)
        .limit(1);
    assert_eq!(Query::sql(sql).unwrap(), built);
    assert_eq!(
        docs(people("agg-builder").find(&built).unwrap()),
        [json!({"city": "Hyderabad", "n": 2})]
    );
}

#[test]
fn aggregates_without_group_by_make_one_row_even_with_no_matches() {
    let s = people("agg-all");
    assert_eq!(
        docs(
            s.sql("SELECT COUNT(*), SUM(age), AVG(age), MIN(age) FROM people")
                .unwrap()
        ),
        [json!({"count": 5, "sum_age": 95.5, "avg_age": 23.875, "min_age": 2.5})]
    );
    assert_eq!(
        docs(
            s.sql("SELECT COUNT(*), SUM(age), AVG(age), MAX(age) FROM people WHERE age > 99")
                .unwrap()
        ),
        [json!({"count": 0, "sum_age": null, "avg_age": null, "max_age": null})]
    );
}

#[test]
fn whole_sums_stay_exact_and_switch_to_floats_on_overflow() {
    let mut s = open(tmp("aggregates-sum"), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for (k, n) in [("a", json!(i64::MAX)), ("b", json!(1)), ("c", json!(-1))] {
        s.insert(&pooja, "n", k, json!({ "v": n }).to_string().as_bytes())
            .unwrap();
    }
    let sum = |w: &str| docs(s.sql(&format!("SELECT SUM(v) FROM n WHERE {w}")).unwrap());
    assert_eq!(sum("v < 2"), [json!({"sum_v": 0})]);
    // The total fits, so it stays exact whatever the order; MAX + 1 does not.
    assert_eq!(sum("v > -2"), [json!({"sum_v": i64::MAX})]);
    assert_eq!(sum("v > 0"), [json!({"sum_v": i64::MAX as f64 + 1.0})]);
}

#[test]
fn bad_grouping_is_refused() {
    for sql in [
        "SELECT * FROM people GROUP BY city",
        "SELECT name, COUNT(*) FROM people",
        "SELECT name FROM people GROUP BY city",
        "SELECT MEDIAN(age) FROM people",
        "SELECT SUM(*) FROM people",
        "SELECT COUNT(age FROM people",
        "SELECT COUNT(*) AS FROM people",
        "SELECT city FROM people GROUP city",
        "SELECT city FROM people GROUP BY",
    ] {
        let err = Query::sql(sql).unwrap_err();
        assert!(matches!(err, VathiDbError::InvalidQuery(_)), "{sql}: {err}");
    }
}
