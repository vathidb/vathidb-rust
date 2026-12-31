//! Full-text search: BM25 ranking over a text field of JSON documents.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::json;
use vathidb::{Store, VathiDbError};

/// Pooja's notes, indexed on `text`.
fn notes(name: &str) -> Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    let docs = [
        ("n1", "Pooja signs every record with post-quantum keys"),
        ("n2", "Backups run every night"),
        ("n3", "Keys keys KEYS: rotate the keys"),
        ("n4", "పూజ గోసిక notes in Telugu"),
        (
            "n5",
            "A much longer note about keys, backups, records, signers and many other things",
        ),
    ];
    for (k, text) in docs {
        let body = json!({ "text": text, "by": "Pooja Gosika" }).to_string();
        s.insert(&pooja, "notes", k, body.as_bytes()).unwrap();
    }
    s.insert(&pooja, "notes", "raw", b"keys but not json")
        .unwrap();
    s.insert(&pooja, "notes", "num", br#"{"text": 42}"#)
        .unwrap();
    s.create_text_index("notes", "text").unwrap();
    s
}

fn keys(s: &Store, text: &str) -> Vec<String> {
    s.search("notes", "text", text, 10)
        .unwrap()
        .into_iter()
        .map(|h| h.key)
        .collect()
}

#[test]
fn more_and_rarer_matches_rank_higher() {
    let s = notes("search-rank");
    // n3 repeats "keys"; n1 is shorter than n5, which also holds it once.
    assert_eq!(keys(&s, "keys"), ["n3", "n1", "n5"]);
    // "backups" is the rarer word, and the short n2 edges out n5, which is three times longer.
    assert_eq!(keys(&s, "backups keys"), ["n2", "n5", "n3", "n1"]);
    assert!(keys(&s, "nothing matches").is_empty());
}

#[test]
fn the_score_is_bm25() {
    let s = notes("search-score");
    let hit = &s.search("notes", "text", "backups", 1).unwrap()[0];
    // Five indexed texts of 8, 4, 6, 5 and 13 words; "backups" is in two of them.
    let (n, df, tf, len) = (5.0_f64, 2.0, 1.0, 4.0);
    let avg = (8.0 + 4.0 + 6.0 + 5.0 + 13.0) / n;
    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
    let want = idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * len / avg));
    assert_eq!(hit.key, "n2");
    assert!((hit.score - want).abs() < 1e-12, "{} vs {want}", hit.score);
    assert_eq!(hit.doc["by"], "Pooja Gosika");
}

#[test]
fn case_and_scripts_do_not_matter() {
    let s = notes("search-case");
    assert_eq!(keys(&s, "POOJA"), ["n1"]);
    assert_eq!(keys(&s, "గోసిక"), ["n4"]);
    assert_eq!(keys(&s, "పూజ"), ["n4"]);
    assert_eq!(s.search("notes", "text", "keys", 2).unwrap().len(), 2);
}

#[test]
fn the_index_follows_writes() {
    let mut s = notes("search-writes");
    let pooja = s.owner_identity();
    s.update(
        &pooja,
        "notes",
        "n2",
        br#"{"text": "no more nightly copies"}"#,
    )
    .unwrap();
    s.delete(&pooja, "notes", "n3").unwrap();
    s.insert(&pooja, "notes", "n6", br#"{"text": "backups again"}"#)
        .unwrap();
    assert_eq!(keys(&s, "backups"), ["n6", "n5"]);
    assert_eq!(keys(&s, "keys"), ["n1", "n5"]);
    assert_eq!(keys(&s, "nightly"), ["n2"]);
}

#[test]
fn searching_without_an_index_says_so() {
    let s = notes("search-none");
    let err = s.search("notes", "by", "Pooja", 5).unwrap_err();
    assert!(matches!(err, VathiDbError::NoTextIndex { .. }));
    assert!(err.to_string().contains("create_text_index"));
}
