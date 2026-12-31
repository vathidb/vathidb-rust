//! After a key rotation the old owner is retired: keyless checks refuse records it signs later.

mod common;

use common::{
    PASSWORD,
    log::{read_entries, write_entries},
    open, tmp,
};
use serde_json::{Value, json};
use vathidb::chain::{Body, Record};
use vathidb::{Labels, merkle, store};

#[test]
fn a_record_by_the_old_owner_after_a_rotation_is_refused_by_keyless_checks() {
    let path = tmp("rotation-old-owner");
    let mut s = open(&path, PASSWORD).unwrap();
    let old_owner = s.owner_identity();
    s.put(&old_owner, b"Pooja before the rotation").unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let new_owner = s.owner_identity();
    s.put(&new_owner, b"Pooja after the rotation").unwrap();
    drop(s);
    let before = store::audit_file(&path).unwrap();
    let n = before.hashes.len() as u64;
    let salt = store::database_salt(&path).unwrap();
    // Someone holding only the old root signs a record and appends it with a correct Merkle root.
    let body = Body {
        ciphertext: "00".repeat(64),
        cipher: "aes-256-gcm-siv+xchacha20-poly1305".into(),
        time: Some(4_102_444_800_000),
    };
    let prev = *before.hashes.last().unwrap();
    let forged =
        Record::new_ed25519(&old_owner, Labels::Current, &salt, n, prev, body).with_pq(&old_owner);
    let mut hashes = before.hashes.clone();
    hashes.push(forged.hash());
    let leaves: Vec<[u8; 32]> = hashes.iter().map(merkle::leaf).collect();
    let root = hex::encode(merkle::root(&leaves));
    let mut rec = serde_json::to_value(&forged).unwrap();
    rec["type"] = json!("record");
    let mut entries: Vec<Value> = read_entries(&path);
    entries.push(rec);
    entries.push(json!({"type": "commit", "root": root, "tag": "00".repeat(32)}));
    write_entries(&path, &entries);
    assert!(
        store::audit_file(&path).is_err(),
        "keyless audit accepted it"
    );
    let out = std::process::Command::new("python3")
        .args(["tools/verify/vathidb_verify.py".as_ref(), path.as_os_str()])
        .output()
        .unwrap();
    assert!(!out.status.success(), "the Python verifier accepted it");
    assert!(open(&path, PASSWORD).is_err());
}
