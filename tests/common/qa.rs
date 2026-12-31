//! Helpers for the QA recovery tests: small databases, state snapshots and parallel sweeps.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use vathidb::{Store, VathiDbError};

use super::{PASSWORD, open, tmp};

/// What a successful open saw: every record's plaintext and whether SLH-DSA is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub records: Vec<Vec<u8>>,
    pub slh: bool,
}

/// Outcome of one open: a panic, an error, or the state it loaded.
#[derive(Debug)]
pub enum Outcome {
    Panic,
    Error(String),
    Loaded(State),
}

/// Snapshot the visible state of an open store.
pub fn state_of(s: &Store) -> State {
    let records = (0..s.len() as u64)
        .map(|i| s.get(i).unwrap().to_vec())
        .collect();
    let owner = s.owner_identity().public_key();
    State {
        records,
        slh: s.slh_enabled(&owner),
    }
}

/// Write `bytes` to `path`, open it with the test password and report what happened.
pub fn open_bytes(path: &Path, bytes: &[u8]) -> Outcome {
    std::fs::write(path, bytes).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        open(path, PASSWORD).map(|s| state_of(&s))
    }));
    match result {
        Err(_) => Outcome::Panic,
        Ok(Err(e)) => Outcome::Error(error_name(&e)),
        Ok(Ok(state)) => Outcome::Loaded(state),
    }
}

/// The keyless audit on these bytes: `None` if it panicked, else the record hashes or an error.
pub fn audit(bytes: &[u8]) -> Option<Result<Vec<[u8; 32]>, String>> {
    catch_unwind(|| vathidb::store::audit_bytes(bytes))
        .ok()
        .map(|r| r.map(|a| a.hashes).map_err(|e| error_name(&e)))
}

fn error_name(e: &VathiDbError) -> String {
    format!("{e:?}")
}

/// A database with one record ("from Pooja") in commit 1 and SLH-DSA turned on in commit 2.
/// Returns its path, both committed states and the file length at the end of commit 1.
pub fn record_then_slh(name: &str) -> (PathBuf, [State; 2], usize) {
    let path = tmp(name);
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja").unwrap();
    let first = state_of(&s);
    let first_end = std::fs::metadata(&path).unwrap().len() as usize;
    s.enable_slh(&pooja).unwrap();
    let second = state_of(&s);
    (path, [first, second], first_end)
}

/// Start offset of every frame in an intact log, plus the file length at the end.
pub fn frame_starts(bytes: &[u8]) -> Vec<usize> {
    let mut starts = vec![];
    let mut pos = 8;
    let header = super::log::header_len(bytes);
    while pos < bytes.len() {
        starts.push(pos);
        pos += header + u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    }
    starts.push(bytes.len());
    starts
}

/// Call `f(i)` for every `i` in `items` on a few threads; each thread gets its own temp file.
/// Items are dealt out in turn, so slow neighbours (one frame's bytes) are spread out.
pub fn sweep<T: Send>(
    name: &str,
    items: &[usize],
    f: impl Fn(&Path, usize) -> T + Sync,
) -> Vec<(usize, T)> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let f = &f;
                scope.spawn(move || {
                    let path = tmp(&format!("{name}-{t}"));
                    let mine = items.iter().skip(t).step_by(threads);
                    mine.map(|&i| (i, f(&path, i))).collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    })
}
