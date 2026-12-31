//! A public transparency log: a folder of signed checkpoints, each with a consistency proof from
//! the one before, that anyone can check with the database's verifier key and no password.
//! `<n>.checkpoint` is a signed note (witness cosignatures may be appended); `<n>.proof` holds
//! the proof from checkpoint `n - 1`, one base64 hash per line.

use std::fs;
use std::path::{Path, PathBuf};

use super::note::{self, Known};
use crate::VathiDbError;
use crate::encoding::base64;
use crate::merkle::{ConsistencyProof, verify_consistency};

/// One checkpoint's state: origin, record count and Merkle root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The database's log origin.
    pub origin: String,
    /// How many records it held.
    pub count: u64,
    /// Their Merkle root.
    pub root: [u8; 32],
}

fn bad(why: &str) -> VathiDbError {
    VathiDbError::Witness(format!("public log: {why}"))
}

/// The path of entry `n` with extension `ext`.
pub fn entry(dir: &Path, n: u64, ext: &str) -> PathBuf {
    dir.join(format!("{n}.{ext}"))
}

/// How many checkpoints the log holds; fails if one is missing before the newest.
pub fn len(dir: &Path) -> Result<u64, VathiDbError> {
    let numbers: Vec<u64> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|e| {
                e.ok()?
                    .file_name()
                    .to_str()?
                    .strip_suffix(".checkpoint")?
                    .parse()
                    .ok()
            })
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let n = match numbers.iter().max() {
        Some(m) => m
            .checked_add(1)
            .ok_or_else(|| bad("an entry number is too large"))?,
        None => 0,
    };
    match (0..n).find(|k| !numbers.contains(k)) {
        Some(gap) => Err(bad(&format!("checkpoint {gap} is missing"))),
        None => Ok(n),
    }
}

/// The state a checkpoint's text names.
pub fn parse(text: &str) -> Result<Head, VathiDbError> {
    let lines: Vec<&str> = text.lines().collect();
    let [origin, count, root, ..] = lines[..] else {
        return Err(bad("a checkpoint needs three lines"));
    };
    let count = count.parse().map_err(|_| bad("bad tree size"))?;
    let root = base64::decode(root).and_then(|r| r.try_into().ok());
    let root = root.ok_or_else(|| bad("bad root hash"))?;
    Ok(Head {
        origin: origin.to_owned(),
        count,
        root,
    })
}

/// The proof file's text.
pub fn encode_proof(path: &[[u8; 32]]) -> String {
    path.iter().map(|h| base64::encode(h) + "\n").collect()
}

fn decode_proof(text: &str) -> Result<Vec<[u8; 32]>, VathiDbError> {
    text.lines()
        .map(|l| base64::decode(l).and_then(|h| h.try_into().ok()))
        .collect::<Option<_>>()
        .ok_or_else(|| bad("bad proof"))
}

/// Check that every checkpoint is signed by one of `vkeys`, that all name one origin, and that
/// each extends the one before; the newest state on success. Give the keys oldest first, one
/// for each key rotation: once a newer key has signed, an older one is no longer accepted, and
/// an older key signs only up to the count where the next took over (see `handover`).
pub fn check(dir: &Path, vkeys: &[&str]) -> Result<Head, VathiDbError> {
    // A mistyped folder is not an empty log.
    if !dir.is_dir() {
        return Err(bad(&format!("no public log folder at {}", dir.display())));
    }
    let (known, limits) = super::handover::limits(dir, vkeys)?;
    let mut current = 0;
    let mut last: Option<Head> = None;
    for n in 0..len(dir)? {
        let note_text = fs::read_to_string(entry(dir, n, "checkpoint"))?;
        let signed = |k: &Known| note::verify(&note_text, std::slice::from_ref(k)).ok();
        let (skipped, text) = known[current..]
            .iter()
            .enumerate()
            .find_map(|(i, k)| Some((i, signed(k)?)))
            .ok_or_else(|| bad(&format!("checkpoint {n} is not signed by a given key")))?;
        current += skipped;
        let head = parse(&text)?;
        if head.count > limits[current] {
            return Err(bad(&format!(
                "checkpoint {n} is signed by a key that was replaced at {} records",
                limits[current]
            )));
        }
        if let Some(prev) = &last {
            if head.origin != prev.origin {
                return Err(bad("the origin changed"));
            }
            let proof = ConsistencyProof {
                old_size: prev.count,
                new_size: head.count,
                path: decode_proof(&fs::read_to_string(entry(dir, n, "proof"))?)?,
            };
            let old = (prev.count, &prev.root);
            if !verify_consistency(&proof, old, (head.count, &head.root)) {
                return Err(bad(&format!(
                    "checkpoint {n} does not extend the one before"
                )));
            }
        }
        last = Some(head);
    }
    last.ok_or_else(|| bad("the log is empty"))
}
