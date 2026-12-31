//! Key handovers in a public log. After a key rotation the new owner key signs a note naming the
//! old key and the record count where it took over, so a checker accepts the old key only for
//! checkpoints up to that count: an old password can't sign a history that runs past it.

use std::fs;
use std::path::{Path, PathBuf};

use super::note::{self, Known};
use crate::VathiDbError;

const KIND: &str = "vathidb handover v1";

/// What the new key signs: the origin, the kind, the count and the old key in hex.
pub fn text(origin: &str, since: u64, old: &[u8; 32]) -> String {
    format!("{origin}\n{KIND}\n{since}\n{}\n", hex::encode(old))
}

/// The handover to key `n`, counting the first key as 0.
pub fn path(dir: &Path, n: usize) -> PathBuf {
    dir.join(format!("{n}.handover"))
}

/// The newest count each key may sign, from `@<count>` after a key or from a handover signed
/// by the next key; with more than one key, every key but the last must have one.
pub fn limits(dir: &Path, vkeys: &[&str]) -> Result<(Vec<Known>, Vec<u64>), VathiDbError> {
    let mut known = Vec::new();
    let mut limits = Vec::new();
    for k in vkeys {
        let (key, at) = k.split_once('@').map_or((*k, None), |(a, b)| (a, Some(b)));
        let at = at.map(|n| n.parse().map_err(|_| bad("bad count after @")));
        known.push(Known::parse(key)?);
        limits.push(at.transpose()?);
    }
    for n in 1..known.len() {
        if limits[n - 1].is_none() {
            limits[n - 1] = handed_over(dir, &known, n)?;
        }
    }
    let last = known.len().saturating_sub(1);
    match limits[..last].iter().position(Option::is_none) {
        Some(i) => Err(bad(&format!(
            "key {} has no handover in the log; give it as <key>@<count>",
            i + 1
        ))),
        None => Ok((
            known,
            limits.into_iter().map(|l| l.unwrap_or(u64::MAX)).collect(),
        )),
    }
}

/// The count in the handover to key `n`, if the log holds one that key signed for key `n - 1`.
fn handed_over(dir: &Path, known: &[Known], n: usize) -> Result<Option<u64>, VathiDbError> {
    let Ok(note_text) = fs::read_to_string(path(dir, n)) else {
        return Ok(None);
    };
    let body = note::verify(&note_text, std::slice::from_ref(&known[n]))
        .map_err(|_| bad(&format!("handover {n} is not signed by key {}", n + 1)))?;
    let lines: Vec<&str> = body.lines().collect();
    let [_, kind, since, old] = lines[..] else {
        return Err(bad(&format!("handover {n} is malformed")));
    };
    if kind != KIND || old != hex::encode(known[n - 1].key) {
        return Err(bad(&format!("handover {n} names another key")));
    }
    since
        .parse()
        .map(Some)
        .map_err(|_| bad(&format!("handover {n} is malformed")))
}

fn bad(why: &str) -> VathiDbError {
    VathiDbError::Witness(format!("public log: {why}"))
}
