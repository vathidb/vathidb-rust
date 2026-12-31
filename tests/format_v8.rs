//! Format version 8 test vectors: exact bytes for entries, which a second reader must decode to
//! the same values and encode back to the same bytes (see docs/FORMAT.md).

mod common;

use common::log::read_entries;
use common::{PASSWORD, tmp};
use serde_json::{Value, json};
use vathidb::store::{entry_from_json, entry_to_json};

/// Each entry with its encoding, in hex.
fn vectors() -> Vec<(Value, &'static str)> {
    vec![
        (
            json!({"type": "signer", "public_key": "33".repeat(32)}),
            "04200000003333333333333333333333333333333333333333333333333333333333333333",
        ),
        (
            json!({"type": "commit", "tag": "ab".repeat(32), "root": "cd".repeat(32)}),
            "0a20000000abababababababababababababababababababababababababababababababab0120000000cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        ),
        (
            json!({"type": "signer_retired", "public_key": "33".repeat(32), "until": 7}),
            "072000000033333333333333333333333333333333333333333333333333333333333333330700000000000000",
        ),
        (
            json!({"type": "grant", "public_key": "33".repeat(32), "collections": "orders\nnotes", "since": 7}),
            "0b2000000033333333333333333333333333333333333333333333333333333333333333330c0000006f72646572730a6e6f7465730700000000000000",
        ),
        (
            json!({
                "type": "record", "id": 1, "prev_hash": "44".repeat(32), "ciphertext": "00ff",
                "author": "33".repeat(32), "signature": "ab".repeat(64), "db": "01".repeat(16),
                "labels": "vathidb", "cipher": "aes-256-gcm+xchacha20-poly1305", "time": 1_766_000_000_000u64
            }),
            "0801000000000000002000000044444444444444444444444444444444444444444444444444444444444444440200000000ff20000000333333333333333333333333333333333333333333333333333333333333333340000000abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab0000011000000001010101010101010101010101010101010700000076617468696462011e0000006165732d3235362d67636d2b7863686163686132302d706f6c793133303501007ccd2d9b010000",
        ),
    ]
}

#[test]
fn vectors_encode_and_decode_exactly() {
    for (value, bytes) in vectors() {
        let encoded = entry_from_json(&value).unwrap();
        assert_eq!(hex::encode(&encoded), bytes, "{value}");
        assert_eq!(entry_to_json(&encoded).unwrap(), value);
    }
}

#[test]
fn any_other_spelling_is_refused() {
    let good = entry_from_json(&vectors()[1].0).unwrap();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut short = good.clone();
    short.pop(); // Cut the root short.
    let mut flag = good.clone();
    flag[37] = 2; // The root's option byte.
    let unknown = [&[99u8][..], &good[1..]].concat();
    for bytes in [trailing, short, flag, unknown] {
        assert!(entry_to_json(&bytes).is_err(), "{}", hex::encode(&bytes));
    }
}

#[test]
fn new_files_are_binary_and_refuse_json_entries() {
    let path = tmp("v8-binary");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(9).any(|w| w == b"\"record\""));
    assert_eq!(read_entries(&path)[0]["version"], 8);
    // Splice in the same commit as JSON, with valid frame checksums.
    let entries = read_entries(&path);
    let commit = serde_json::to_vec(entries.last().unwrap()).unwrap();
    let mut file = bytes.clone();
    file.extend((commit.len() as u32).to_le_bytes());
    file.extend(vathidb::encoding::crc32::hash(&commit).to_le_bytes());
    let header = file[file.len() - 8..].to_vec();
    file.extend(vathidb::encoding::crc32::hash(&header).to_le_bytes());
    file.extend(&commit);
    std::fs::write(&path, file).unwrap();
    assert!(common::open(&path, PASSWORD).is_err());
    assert!(vathidb::store::audit_file(&path).is_err());
}
