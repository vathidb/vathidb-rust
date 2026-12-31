//! Shared helpers for integration tests.

// Each test crate uses only some of these helpers.
#![allow(dead_code)]

pub mod log;
pub mod qa;
pub mod sim;
pub mod witness_cli;

use std::path::{Path, PathBuf};

use vathidb::{KdfParams, Store, VathiDbError};

pub const PASSWORD: &[u8] = b"Tq8-vexed-Lunar-orbit-51";

/// `Store::open`, but a new store uses the minimum Argon2id settings so tests stay fast.
pub fn open(path: impl AsRef<Path>, password: &[u8]) -> Result<Store, VathiDbError> {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .open(path, password)
}

/// A fresh, unused temp file path for one test.
pub fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vathidb-{name}-{}.json", std::process::id()));
    // A process id can come back, so clear what an earlier run left, file or folder.
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_dir_all(&p);
    p
}

/// A store holding two records written by the owner.
pub fn two_records(name: &str) -> PathBuf {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"first").unwrap();
    s.put(&me, b"second").unwrap();
    path
}

/// The documents of query rows, in order.
pub fn docs(rows: Vec<vathidb::query::Row>) -> Vec<serde_json::Value> {
    rows.into_iter().map(|r| r.doc).collect()
}
