//! Security QA: attacks on encryption bindings, key slots, signatures and file parsing.
//! Passing tests are attacks that are correctly rejected; ignored ones show a weakness.

mod common;

use std::panic::catch_unwind;

use common::log::{edit_entries, nth_of, read_entries, write_entries};
use common::{PASSWORD, two_records};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vathidb::crypto::{KdfParams, random_bytes};
use vathidb::signing::{Identity, pq, slh};
use vathidb::store::audit_bytes;
use vathidb::{RecoveryKey, Store, VathiDbError};

const NEW_PASSWORD: &[u8] = b"Mossy-kettle-Draft-97-quill";

fn auth_err(path: &std::path::Path) -> bool {
    matches!(
        common::open(path, PASSWORD),
        Err(VathiDbError::Authentication)
    )
}

#[test]
fn a_slot_from_another_database_with_the_same_password_does_not_unlock() {
    let (a, b) = (two_records("qa-slot-a"), two_records("qa-slot-b"));
    let a_slot = read_entries(&a)[nth_of(&read_entries(&a), "key_slot", 0)].clone();
    edit_entries(&b, |e| {
        let i = nth_of(e, "key_slot", 0);
        e[i] = a_slot;
    });
    assert!(auth_err(&b));
}

#[test]
fn a_record_copied_from_another_database_is_rejected() {
    let (a, b) = (two_records("qa-copy-a"), two_records("qa-copy-b"));
    let ea = read_entries(&a);
    let rec = ea[nth_of(&ea, "record", 1)].clone();
    edit_entries(&b, |e| {
        let i = nth_of(e, "record", 1);
        e[i] = rec;
    });
    assert!(common::open(&b, PASSWORD).is_err());
}

#[test]
fn swapping_record_ciphertexts_is_detected() {
    let path = two_records("qa-swap");
    edit_entries(&path, |e| {
        let (i, j) = (nth_of(e, "record", 0), nth_of(e, "record", 1));
        let ct = e[i]["ciphertext"].clone();
        e[i]["ciphertext"] = e[j]["ciphertext"].clone();
        e[j]["ciphertext"] = ct;
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn relabelling_a_record_as_single_layer_aes_gcm_is_detected() {
    let path = two_records("qa-cipher");
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 1);
        e[i]["cipher"] = "aes-256-gcm".into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn stripping_the_slot_cipher_label_is_detected() {
    let path = two_records("qa-slot-cipher");
    edit_entries(&path, |e| {
        let i = nth_of(e, "key_slot", 0);
        e[i].as_object_mut().unwrap().remove("cipher");
    });
    assert!(auth_err(&path));
}

#[test]
fn changing_the_database_name_or_its_settings_is_detected() {
    let path = two_records("qa-labels");
    edit_entries(&path, |e| {
        e[0].as_object_mut().unwrap().remove("labels");
    });
    assert!(auth_err(&path));
    let path = two_records("qa-init-kdf");
    edit_entries(&path, |e| e[0]["kdf"]["iterations"] = 3.into());
    assert!(auth_err(&path));
}

#[test]
fn a_signer_and_record_after_the_last_commit_are_ignored() {
    let path = two_records("qa-tail-signer");
    let evil = Identity::generate();
    edit_entries(&path, |e| {
        let pk = hex::encode(evil.public_key());
        let ml = hex::encode(evil.public().ml_dsa);
        e.push(json!({ "type": "signer", "public_key": pk }));
        e.push(json!({ "type": "pq_signer", "public_key": pk, "ml_dsa": ml, "since": 2 }));
    });
    let s = common::open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 2);
    assert!(!s.is_trusted(&evil.public_key()));
}

#[test]
fn a_forged_commit_tag_is_rejected() {
    let path = two_records("qa-forged-commit");
    let pk = hex::encode(Identity::generate().public_key());
    edit_entries(&path, |e| {
        e.push(json!({ "type": "signer", "public_key": pk }));
        e.push(json!({ "type": "commit", "tag": hex::encode(random_bytes::<32>()) }));
    });
    assert!(auth_err(&path));
}

#[test]
fn skipping_the_ml_dsa_signature_is_detected() {
    let path = two_records("qa-skip-pq");
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 1);
        e[i].as_object_mut().unwrap().remove("pq_signature");
    });
    assert!(common::open(&path, PASSWORD).is_err());
    let path = two_records("qa-since");
    edit_entries(&path, |e| {
        let i = nth_of(e, "pq_signer", 0);
        e[i]["since"] = u64::MAX.into();
    });
    assert!(auth_err(&path));
}

#[test]
fn upper_case_hex_signatures_are_detected_on_open() {
    let path = two_records("qa-hex-case");
    edit_entries(&path, |e| {
        let i = nth_of(e, "record", 1);
        e[i]["signature"] = e[i]["signature"].as_str().unwrap().to_uppercase().into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn weak_slot_settings_and_too_many_slots_are_refused() {
    let path = two_records("qa-weak-slot");
    edit_entries(&path, |e| {
        let i = nth_of(e, "key_slot", 0);
        e[i]["kdf"]["memory_kib"] = 8.into();
    });
    let r = common::open(&path, PASSWORD);
    assert!(matches!(r, Err(VathiDbError::InvalidKdf(_))));
    let path = two_records("qa-many-slots");
    edit_entries(&path, |e| {
        let i = nth_of(e, "key_slot", 0);
        let slot = e[i].clone();
        e.splice(i + 1..i + 1, std::iter::repeat_n(slot, 8));
    });
    assert!(matches!(
        common::open(&path, PASSWORD),
        Err(VathiDbError::Corrupt(0))
    ));
}

/// Hostile values in every field must give an error from the keyless audit, never a panic.
#[test]
fn malformed_files_never_panic() {
    let path = two_records("qa-fuzz");
    let base = read_entries(&path);
    let hostile = [
        json!(""),
        json!("zz"),
        json!(-1),
        json!(u64::MAX),
        json!(null),
        json!({}),
        json!("ab".repeat(4000)),
        json!(hex::encode(random_bytes::<1952>())),
        json!(hex::encode([0xffu8; 3309])),
    ];
    for (i, entry) in base.iter().enumerate() {
        for key in entry.as_object().unwrap().keys() {
            for v in &hostile {
                let mut e = base.clone();
                e[i][key] = v.clone();
                write_entries(&path, &e);
                let bytes = std::fs::read(&path).unwrap();
                let run = catch_unwind(|| audit_bytes(&bytes).is_ok());
                assert!(run.is_ok(), "audit panicked: entry {i} {key} = {v}");
            }
        }
    }
    let bytes = std::fs::read(&path).unwrap();
    for cut in [0, 7, 8, 12, 16, bytes.len() / 2, bytes.len() - 1] {
        assert!(
            catch_unwind(|| audit_bytes(&bytes[..cut]).is_ok()).is_ok(),
            "cut {cut}"
        );
    }
}

#[test]
fn random_post_quantum_keys_and_signatures_never_panic() {
    for (pk, sig) in [
        (
            random_bytes::<1952>().to_vec(),
            random_bytes::<3309>().to_vec(),
        ),
        (vec![0xff; 1952], vec![0xff; 3309]),
        (vec![], vec![]),
    ] {
        assert!(!catch_unwind(|| pq::verify(&pk, b"m", &sig, b"c")).unwrap());
    }
    let (pk, sig) = (random_bytes::<32>(), random_bytes::<7856>());
    assert!(!catch_unwind(|| slh::verify(&pk, b"m", &sig, b"c")).unwrap());
}

/// Changing the password keeps the root secret, and `unlock` tries slots after the last
/// commit too: the old password's slot, appended to the current file, opens it.
#[test]
fn an_old_password_slot_appended_to_the_current_file_does_not_open_it() {
    let path = two_records("qa-old-slot");
    let entries = read_entries(&path);
    let old_slot = entries[nth_of(&entries, "key_slot", 0)].clone();
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.change_password(NEW_PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"written after the change").unwrap();
    drop(s);
    edit_entries(&path, |e| e.push(old_slot));
    assert!(common::open(&path, PASSWORD).is_err());
}

/// The header's slot label joins fields with `:` and `,` without escaping, so one forged slot
/// whose `cipher` holds the text of a second slot gives the same tag as the real two slots.
/// With the real password slot appended after the commit, the file opens, and the next write
/// drops that tail: the database is locked out and the recovery slot is gone.
#[test]
fn a_forged_slot_list_with_the_same_label_is_rejected() {
    let path = two_records("qa-slot-label");
    let _recovery: RecoveryKey = common::open(&path, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    edit_entries(&path, |e| {
        let (p, r) = (nth_of(e, "key_slot", 0), nth_of(e, "key_slot", 1));
        let (real, rec) = (e[p].clone(), e[r].clone());
        let c = real["cipher"].as_str().unwrap();
        let digest = hex::encode(Sha256::digest(rec["wrapped"].as_str().unwrap()));
        let salt = rec["salt"].as_str().unwrap();
        let mut forged = real.clone();
        forged["cipher"] = Value::from(format!("{c},Recovery:{salt}::{digest}:{c}"));
        e[p] = forged;
        e.remove(r);
        e.push(real);
    });
    assert!(common::open(&path, PASSWORD).is_err());
}

/// Each slot may ask for 4 GiB and 64 passes, and a file may hold 8 slots: opening a
/// malicious file can take 32 GiB-passes x 64 of Argon2id work before any tag is checked.
#[test]
fn the_largest_accepted_argon2id_settings_stay_affordable() {
    let max = KdfParams {
        memory_kib: 4 * 1024 * 1024,
        iterations: 64,
        parallelism: 16,
    };
    assert!(max.validate().is_err());
}

#[test]
fn a_recovery_key_from_another_database_does_not_open_this_one() {
    let (a, b) = (two_records("qa-rk-a"), two_records("qa-rk-b"));
    let key = common::open(&a, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    common::open(&b, PASSWORD)
        .unwrap()
        .add_recovery_key()
        .unwrap();
    let r = Store::options().open_with_recovery_key(&b, &key);
    assert!(matches!(r, Err(VathiDbError::Authentication)));
}
