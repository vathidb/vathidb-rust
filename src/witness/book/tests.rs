//! Unit tests for the witness's anchor book.

use super::*;
use crate::store::anchor_owner::Signed;

fn anchor(count: u64, head: &str, slh: u64) -> String {
    signed(count, head, slh, None)
}

/// An anchor signed by one owner, as a store writes it (with a tag the witness can't check).
fn signed(count: u64, head: &str, slh: u64, root: Option<&str>) -> String {
    let (owner, sig) = Signed {
        salt: &SALT,
        count,
        head,
        keys: vec![1, 1, slh],
        root,
        tag: "00",
    }
    .seal(&[3; 32]);
    let root = root
        .map(|r| format!(r#","root":"{r}""#))
        .unwrap_or_default();
    format!(
        r#"{{"count":{count},"head":"{head}","settings":{{"signers":1,"pq":1,"slh":{slh}}}{root},"tag":"00","owner":"{owner}","sig":"{sig}"}}"#
    )
}

const SALT: [u8; 16] = [7; 16];

#[test]
fn an_unsigned_anchor_is_refused() {
    let dir = std::env::temp_dir().join(format!("vathidb-book-unsigned-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book = Book::new(&dir).unwrap();
    let plain = r#"{"count":9,"head":"aa","settings":{"signers":1,"pq":1,"slh":0},"tag":"00"}"#;
    let err = book.save(&SALT, plain, None).unwrap_err();
    assert!(err.to_string().contains("no owner signature"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_moves_forward() {
    let dir = std::env::temp_dir().join(format!("vathidb-book-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book = Book::new(&dir).unwrap();
    let salt = SALT;
    book.save(&salt, &anchor(5, "aa", 0), None).unwrap();
    for (data, why) in [
        (anchor(4, "aa", 0), "anchor has 5 records, not 4"),
        (anchor(5, "bb", 0), "record 5 differs from the anchored one"),
        ("{}".to_owned(), "not an anchor as a store writes it"),
        (
            anchor(6, "aa", 0).replace("\"tag\"", "\"x\":1,\"tag\""),
            "not an anchor as a store writes it",
        ),
        (
            anchor(6, "aa", 0).replace("\"count\"", " \"count\""),
            "not an anchor as a store writes it",
        ),
    ] {
        let err = book.save(&salt, &data, None).unwrap_err();
        assert_eq!(err.to_string(), format!("rollback witness: {why}"));
    }
    book.save(&salt, &anchor(5, "aa", 1), None).unwrap();
    assert!(book.save(&salt, &anchor(9, "cc", 0), None).is_err());
    book.save(&salt, &anchor(9, "cc", 1), None).unwrap();
    assert_eq!(book.load(&salt).unwrap(), Some(anchor(9, "cc", 1)));
    let _ = std::fs::remove_dir_all(&dir);
}

fn rooted(count: u64, root: &[u8; 32]) -> String {
    signed(count, "aa", 0, Some(&hex::encode(root)))
}

#[test]
fn a_rooted_anchor_moves_only_with_a_consistency_proof() {
    use crate::merkle::{leaf, prove_consistency, root};
    let dir = std::env::temp_dir().join(format!("vathidb-book-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book = Book::new(&dir).unwrap();
    let salt = SALT;
    let leaves: Vec<_> = (0..9u8).map(|i| leaf(&[i; 32])).collect();
    let at = |n: usize| root(&leaves[..n]);
    let done = |r: Result<Saved, VathiDbError>| matches!(r, Ok(Saved::Done(Some(_))));
    assert!(done(book.save(&salt, &rooted(5, &at(5)), None)));
    assert_eq!(
        book.save(&salt, &rooted(9, &at(9)), None).unwrap(),
        Saved::NeedProof(5)
    );
    let path = prove_consistency(&leaves, 5).unwrap().path;
    // A rebuilt history with more records can't show a proof from the anchored root.
    let mut forged = leaves.clone();
    forged[2] = leaf(&[99; 32]);
    let forged_root = root(&forged);
    let err = book.save(&salt, &rooted(9, &forged_root), Some(path.clone()));
    assert!(err.unwrap_err().to_string().contains("does not extend"));
    assert!(
        book.save(&salt, &anchor(9, "aa", 0), Some(path.clone()))
            .is_err()
    );
    assert!(book.save(&salt, &rooted(5, &forged_root), None).is_err());
    let Ok(Saved::Done(Some(c))) = book.save(&salt, &rooted(9, &at(9)), Some(path)) else {
        panic!("not saved");
    };
    assert!(c.verify(&book.key(), &salt, 9, &at(9)));
    // The key survives a restart of the witness.
    assert_eq!(Book::new(&dir).unwrap().key(), book.key());
    let _ = std::fs::remove_dir_all(&dir);
}

fn sealed(salt: &[u8], count: u64, keys: &[&[u8; 32]]) -> String {
    let key = keys.last().unwrap();
    let tag = "00";
    let (owner, sig) = Signed {
        salt,
        count,
        head: "aa",
        keys: vec![1, 1, 0],
        root: None,
        tag,
    }
    .seal(key);
    let passes = crate::store::anchor_owner::passes(salt, keys)
        .map(|p| format!(r#","passes":"{p}""#))
        .unwrap_or_default();
    format!(
        r#"{{"count":{count},"head":"aa","settings":{{"signers":1,"pq":1,"slh":0}},"tag":"{tag}","owner":"{owner}","sig":"{sig}"{passes}}}"#
    )
}

#[test]
fn a_new_owner_moves_the_anchor_only_through_a_handover() {
    let dir = std::env::temp_dir().join(format!("vathidb-handover-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book = Book::new(&dir).unwrap();
    let (salt, a, b) = ([9u8; 16], [1u8; 32], [2u8; 32]);
    book.save(&salt, &sealed(&salt, 1, &[&a]), None).unwrap();
    assert!(book.save(&salt, &sealed(&salt, 2, &[&b]), None).is_err());
    book.save(&salt, &sealed(&salt, 2, &[&a, &b]), None)
        .unwrap();
    assert!(book.save(&salt, &sealed(&salt, 3, &[&a]), None).is_err());
    book.save(&salt, &sealed(&salt, 3, &[&a, &b]), None)
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_enrolled_owner_keeps_its_anchor_after_a_key_rotation() {
    let dir = std::env::temp_dir().join(format!("vathidb-book-rotated-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book = Book::new(&dir).unwrap();
    let salt = crate::crypto::random_bytes::<16>();
    let (a, b) = (
        crate::crypto::random_bytes::<32>(),
        crate::crypto::random_bytes::<32>(),
    );
    let first = sealed(&salt, 1, &[&a]);
    let owner: serde_json::Value = serde_json::from_str(&first).unwrap();
    super::super::enrol::enrol(&dir, &salt, owner["owner"].as_str().unwrap()).unwrap();
    let rotated = sealed(&salt, 2, &[&a, &b]);
    book.save(&salt, &rotated, None).unwrap();
    assert_eq!(book.load(&salt).unwrap(), Some(rotated));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_anchor_may_fill_but_not_pass_the_size_limit() {
    let dir = std::env::temp_dir().join(format!("vathidb-book-size-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book = Book::new(&dir).unwrap();
    let head = |extra: usize| "ab".repeat(1000 + extra);
    let base = anchor(1, &head(0), 0).len();
    let fits = anchor(1, &head((MAX_ANCHOR - base) / 2), 0);
    let over = anchor(10, &head((MAX_ANCHOR - base) / 2), 0);
    assert_eq!((fits.len(), over.len()), (MAX_ANCHOR, MAX_ANCHOR + 1));
    book.save(&SALT, &fits, None).unwrap();
    assert!(book.save(&SALT, &over, None).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A fresh, empty book in its own folder.
fn fresh(name: &str) -> (std::path::PathBuf, Book) {
    let dir = std::env::temp_dir().join(format!("vathidb-book-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book = Book::new(&dir).unwrap();
    (dir, book)
}

/// An anchor signed with `key`, counting `councils` when given.
fn counted(key: &[u8; 32], count: u64, councils: Option<u64>) -> String {
    let mut keys = vec![1, 1, 0];
    keys.extend(councils);
    let (owner, sig) = Signed {
        salt: &SALT,
        count,
        head: "aa",
        keys,
        root: None,
        tag: "00",
    }
    .seal(key);
    let councils = councils
        .map(|c| format!(r#","councils":{c}"#))
        .unwrap_or_default();
    format!(
        r#"{{"count":{count},"head":"aa","settings":{{"signers":1,"pq":1,"slh":0{councils}}},"tag":"00","owner":"{owner}","sig":"{sig}"}}"#
    )
}

#[test]
fn a_load_answer_is_signed_for_the_nonce_and_names_the_anchor() {
    use super::super::reply::{LoadProof, NONE};
    let (dir, book) = fresh("signed-load");
    let nonce = crate::crypto::random_bytes::<32>();
    let proof = |line: &str, prefix: &str| line.strip_prefix(prefix).unwrap().to_owned();
    let none = book.signed_load(&SALT, &nonce).unwrap();
    assert!(LoadProof::verify(
        &proof(&none, "NONE "),
        &book.key(),
        &SALT,
        &nonce,
        NONE
    ));
    let saved = anchor(3, "aa", 0);
    book.save(&SALT, &saved, None).unwrap();
    let found = book.signed_load(&SALT, &nonce).unwrap();
    let rest = proof(&found, &format!("FOUND {saved} "));
    assert!(LoadProof::verify(&rest, &book.key(), &SALT, &nonce, &saved));
    assert!(!LoadProof::verify(&rest, &book.key(), &SALT, &nonce, NONE));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_enrolled_owner_itself_is_let_in_and_a_stranger_is_not() {
    let (dir, book) = fresh("enrolled-self");
    let (owner, stranger) = (
        crate::crypto::random_bytes::<32>(),
        crate::crypto::random_bytes::<32>(),
    );
    let first = counted(&owner, 1, None);
    let v: serde_json::Value = serde_json::from_str(&first).unwrap();
    super::super::enrol::enrol(&dir, &SALT, v["owner"].as_str().unwrap()).unwrap();
    assert!(
        book.save(&SALT, &counted(&stranger, 1, None), None)
            .is_err()
    );
    book.save(&SALT, &first, None).unwrap();
    assert_eq!(book.load(&SALT).unwrap(), Some(first));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_anchor_that_stops_counting_councils_is_refused() {
    let (dir, book) = fresh("councils");
    let key = crate::crypto::random_bytes::<32>();
    book.save(&SALT, &counted(&key, 1, Some(1)), None).unwrap();
    let err = book.save(&SALT, &counted(&key, 2, None), None).unwrap_err();
    assert!(err.to_string().contains("no longer covers"));
    book.save(&SALT, &counted(&key, 2, Some(1)), None).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_same_rooted_anchor_sent_again_is_accepted() {
    let (dir, book) = fresh("resent");
    let root = crate::crypto::random_bytes::<32>();
    book.save(&SALT, &rooted(5, &root), None).unwrap();
    book.save(&SALT, &rooted(5, &root), None).unwrap();
    assert_eq!(book.load(&SALT).unwrap(), Some(rooted(5, &root)));
    let _ = std::fs::remove_dir_all(&dir);
}
