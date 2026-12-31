//! A recovery key split among people: any k of n shares open the database, fewer do not.

mod common;

use common::{PASSWORD, two_records};
use vathidb::{RecoveryKey, RecoveryShare, Store};

/// Five shares of a database's recovery key, any three needed, as written down.
fn shares(name: &str) -> (std::path::PathBuf, Vec<String>) {
    let path = two_records(name);
    let key = common::open(&path, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let texts = key
        .split(3, 5)
        .unwrap()
        .iter()
        .map(|s| s.to_text().to_string())
        .collect();
    (path, texts)
}

fn parse(texts: &[&String]) -> Vec<RecoveryShare> {
    texts
        .iter()
        .map(|t| RecoveryShare::parse(t).unwrap())
        .collect()
}

#[test]
fn any_three_of_five_shares_open_the_database() {
    let (path, texts) = shares("shares-open");
    for pick in [[0, 1, 2], [4, 2, 0], [1, 3, 4]] {
        let key = RecoveryKey::combine(&parse(&pick.map(|i| &texts[i]))).unwrap();
        let s = Store::options()
            .open_with_recovery_key(&path, &key)
            .unwrap();
        assert_eq!(*s.get(0).unwrap(), b"first");
    }
}

#[test]
fn too_few_repeated_or_mixed_shares_are_refused() {
    let (_, pooja) = shares("shares-pooja");
    let (_, gosika) = shares("shares-gosika");
    let cases = [
        vec![&pooja[0], &pooja[1]],
        vec![&pooja[0], &pooja[0], &pooja[1]],
        vec![&pooja[0], &pooja[1], &gosika[2]],
    ];
    for case in cases {
        assert!(RecoveryKey::combine(&parse(&case)).is_err());
    }
    for bad in [
        "vathidb-share-1-00",
        "not a share",
        &pooja[0].replace("-1-", "-0-"),
    ] {
        assert!(RecoveryShare::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn split_needs_two_to_n_shares() {
    let key = RecoveryKey::generate();
    assert!(key.split(1, 5).is_err());
    assert!(key.split(4, 3).is_err());
    assert_eq!(key.split(2, 2).unwrap().len(), 2);
}

#[test]
fn shares_typed_in_capitals_with_spaces_still_combine() {
    let key = RecoveryKey::generate();
    let shares = key.split(2, 3).unwrap();
    let typed: Vec<RecoveryShare> = shares[..2]
        .iter()
        .map(|s| format!("  {} ", s.to_text().to_uppercase()))
        .map(|t| RecoveryShare::parse(&t).unwrap())
        .collect();
    let back = RecoveryKey::combine(&typed).unwrap();
    assert_eq!(back.to_text().as_str(), key.to_text().as_str());
}
