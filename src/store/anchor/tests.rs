//! Unit tests for the rollback anchor.

use super::*;
use std::sync::Mutex;

const KEY: [u8; 32] = [9; 32];
const SALT: [u8; 16] = [1; 16];
const L: Labels = Labels::Current;

#[derive(Default)]
struct Memory(Mutex<Option<String>>);

impl Anchor for Memory {
    fn load(&self, _: &[u8]) -> Result<Option<String>, VathiDbError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, _: &[u8], data: &str) -> Result<(), VathiDbError> {
        *self.0.lock().unwrap() = Some(data.to_string());
        Ok(())
    }
}

fn keys(signers: u64, pq: u64, slh: u64) -> Settings {
    Settings {
        signers,
        pq,
        slh,
        retired: None,
        grants: None,
        councils: None,
    }
}

#[test]
fn fewer_signer_keys_than_anchored_is_a_rollback() {
    let a = Memory::default();
    let now = State {
        count: 0,
        head: [0; 32],
        settings: keys(1, 1, 1),
        root: crate::merkle::root(&[]),
    };
    update(&a, &SALT, &[&KEY], L, now, &|_| Ok(Vec::new())).unwrap();
    assert!(check(&a, &SALT, &[&KEY], L, &[], keys(2, 1, 1)).is_ok());
    let err = check(&a, &SALT, &[&KEY], L, &[], keys(1, 1, 0)).unwrap_err();
    let text = err.to_string();
    assert!(text.starts_with("rollback detected: anchor has 1 SLH-DSA keys, file has 0;"));
}

#[test]
fn an_anchor_saved_before_settings_were_covered_still_opens() {
    let head = hex::encode([0; 32]);
    let old = Head {
        count: 0,
        head: head.clone(),
        settings: None,
        root: None,
        tag: String::new(),
        owner: None,
        sig: None,
        passes: None,
    };
    let tag = hex::encode(crypto::mac(&KEY, &tag_bytes(L, &SALT, &old)).unwrap());
    let old = format!(r#"{{"count":0,"head":"{head}","tag":"{tag}"}}"#);
    let a = Memory(Mutex::new(Some(old.clone())));
    assert!(check(&a, &SALT, &[&KEY], L, &[], keys(0, 0, 0)).is_ok());
    // Adding settings to an old anchor breaks its tag.
    let forged = old.replace(
        r#""tag""#,
        r#""settings":{"signers":0,"pq":0,"slh":0},"tag""#,
    );
    let a = Memory(Mutex::new(Some(forged)));
    assert!(check(&a, &SALT, &[&KEY], L, &[], keys(0, 0, 0)).is_err());
}
