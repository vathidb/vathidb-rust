//! `find`, `search` and `sql`.

use super::harness::*;

/// A database with Pooja's team as JSON documents.
fn team(env: &Env) -> String {
    let db = env.path("db.json");
    let people = [
        (
            "pooja",
            r#"{"name":"Pooja Gosika","age":31,"bio":"writes the signing code"}"#,
        ),
        (
            "pooja-r2",
            r#"{"name":"Gosika R","age":27,"bio":"runs the nightly backups"}"#,
        ),
        (
            "gosika-a",
            r#"{"name":"Gosika A","age":35,"bio":"reviews signing and key rotation"}"#,
        ),
    ];
    for (key, doc) in people {
        let o = env.run(&["insert", &db, "people", key, doc], &[PW]);
        assert_eq!(code(&o), 0, "{}", err(&o));
    }
    db
}

fn keys_of(o: &std::process::Output) -> Vec<String> {
    out(o)
        .lines()
        .map(|l| l.split('\t').next().unwrap().to_owned())
        .collect()
}

#[test]
fn find_filters_sorts_and_limits() {
    let env = Env::new("q-find");
    let db = team(&env);
    let o = env.run(&["find", &db, "people", "age>=30", "--sort", "-age"], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(keys_of(&o), ["gosika-a", "pooja"]);
    let o = env.run(
        &["find", &db, "people", "name^=Pooja", "--select", "age"],
        &[PW],
    );
    assert_eq!(out(&o), "pooja\t{\"age\":31}");
    let o = env.run(&["find", &db, "people", "age!=31", "--limit", "1"], &[PW]);
    assert_eq!(keys_of(&o), ["gosika-a"]);
    let o = env.run(&["find", &db, "people", "name=Gosika R"], &[PW]);
    assert_eq!(keys_of(&o), ["pooja-r2"]);
}

#[test]
fn search_ranks_by_relevance() {
    let env = Env::new("q-search");
    let db = team(&env);
    let o = env.run(
        &["search", &db, "people", "bio", "signing", "rotation"],
        &[PW],
    );
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(keys_of(&o), ["gosika-a", "pooja"]);
    let o = env.run(
        &["search", &db, "people", "bio", "signing", "--limit", "1"],
        &[PW],
    );
    assert_eq!(keys_of(&o), ["pooja"]);
    let o = env.run(
        &["search", &db, "people", "bio", "--limit", "1", "signing"],
        &[PW],
    );
    assert_eq!(keys_of(&o), ["pooja"]);
}

#[test]
fn sql_runs_a_select() {
    let env = Env::new("q-sql");
    let db = team(&env);
    let sql = "SELECT name FROM people WHERE age > 30 ORDER BY age DESC";
    let o = env.run(&["sql", &db, sql], &[PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        out(&o),
        "gosika-a\t{\"name\":\"Gosika A\"}\npooja\t{\"name\":\"Pooja Gosika\"}"
    );
    let o = env.run(&["sql", &db, "SELECT FROM"], &[PW]);
    assert_failed(&o, "invalid query");
}

#[test]
fn bad_query_arguments_are_usage_errors() {
    let env = Env::new("q-usage");
    let db = env.path("db.json");
    for args in [
        vec!["find", &db],
        vec!["find", &db, "people", "no-operator"],
        vec!["find", &db, "people", "=1"],
        vec!["find", &db, "people", "--limit", "many"],
        vec!["find", &db, "people", "--sort"],
        vec!["search", &db, "people", "bio"],
        vec!["sql", &db],
        vec!["search", &db, "people", "bio", "x", "--limit", "-1"],
        vec!["search", &db, "people", "bio", "signing", "--limit"],
        vec!["search", &db, "people", "bio", "--limit", "1"],
    ] {
        assert_usage(&env.run_no_stdin(&args));
    }
}
