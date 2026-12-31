//! A mark beside the access log, sealed with the newest log key, saying how far the log was verified, so a session start checks only newer lines.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::LogHead;
use crate::VathiDbError;
use crate::crypto::{Key, ct_eq, mac};

const LABEL: &str = "vathidb access log checked v1";

/// Where a verified log ends: its byte length, head and key epoch.
pub(crate) struct Resume {
    pub offset: u64,
    pub head: LogHead,
    pub epoch: usize,
}

fn path(log: &Path) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(".checked");
    PathBuf::from(name)
}

/// A running SHA-256 of the log's first `len` bytes, if it holds that many.
fn prefix_state(log: &Path, len: u64) -> Option<Sha256> {
    let mut bytes = Vec::new();
    std::fs::File::open(log)
        .ok()?
        .take(len)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == len).then(|| Sha256::new_with_prefix(&bytes))
}

/// The newest log key and a running hash of the checked bytes, so the mark is resealed cheaply after every line.
pub(crate) struct Sealer {
    key: Key,
    prefix: Sha256,
}

impl Sealer {
    pub(crate) fn new(key: &Key) -> Self {
        let (key, prefix) = (Key(key.0), Sha256::new());
        Sealer { key, prefix }
    }

    /// Bytes just checked or written, right after those before.
    pub(crate) fn add(&mut self, bytes: &[u8]) {
        self.prefix.update(bytes);
    }
}

/// Seal how far `w`'s log is checked; a failure only costs a full check later. `sync` waits for the disk.
pub(crate) fn seal(w: &super::Writer, sync: bool) -> Result<(), VathiDbError> {
    let prefix = hex::encode(w.seal.prefix.clone().finalize());
    let (head, count) = (hex::encode(w.head.hash), w.head.count);
    let body = format!("{} {count} {head} {} {prefix}", w.checked, w.epoch);
    let tag = hex::encode(mac(&w.seal.key.0, format!("{LABEL}\0{body}").as_bytes())?);
    let mut file = crate::store::lock::private(&path(&w.path))?;
    file.set_len(0)?;
    file.write_all(format!("{body} {tag}\n").as_bytes())?;
    if sync {
        file.sync_data()?;
    }
    Ok(())
}

/// The sealed point and the hash of the bytes before it, if the mark is genuine and names a known epoch; an edit of the bytes it covers is refused.
fn load(log: &Path, key: &Key, epochs: usize) -> Result<Option<(Resume, Sha256)>, VathiDbError> {
    let Some((r, prefix)) = genuine(log, key) else {
        return Ok(None);
    };
    // A genuine mark over more bytes than the log now holds means lines were cut off its end.
    let len = std::fs::metadata(log).map_or(0, |m| m.len());
    if len < r.offset {
        return Err(VathiDbError::AccessLogTampered(r.head.count));
    }
    let state = prefix_state(log, r.offset);
    let same = state
        .as_ref()
        .is_some_and(|h| hex::encode(h.clone().finalize()) == prefix);
    // Bytes inside the sealed prefix never change: a genuine mark over different bytes means an edit.
    if !same {
        return Err(VathiDbError::AccessLogTampered(r.head.count));
    }
    Ok(state.filter(|_| r.epoch < epochs).map(|h| (r, h)))
}

/// A mark sealed with `key`, with the prefix hash it names.
fn genuine(log: &Path, key: &Key) -> Option<(Resume, String)> {
    let mark = std::fs::read_to_string(path(log)).ok()?;
    let (body, tag) = mark.trim_end().rsplit_once(' ')?;
    let want = hex::encode(mac(&key.0, format!("{LABEL}\0{body}").as_bytes()).ok()?);
    if !ct_eq(want.as_bytes(), tag.as_bytes()) {
        return None;
    }
    let p: Vec<&str> = body.split(' ').collect();
    let [offset, count, head, epoch, prefix] = p[..] else {
        return None;
    };
    let resume = Resume {
        offset: offset.parse().ok()?,
        head: LogHead {
            count: count.parse().ok()?,
            hash: crate::encoding::decode_hex::<32>(head)?,
        },
        epoch: epoch.parse().ok()?,
    };
    Some((resume, prefix.to_owned()))
}

/// Check `w`'s log from its sealed point (or the start), then seal how far it now verifies.
pub(super) fn resume(w: &mut super::Writer, key: &Key) -> Result<(), VathiDbError> {
    match load(&w.path, key, w.signers.len()) {
        Ok(Some((r, prefix))) => {
            (w.checked, w.head, w.epoch, w.seal.prefix) = (r.offset, r.head, r.epoch, prefix)
        }
        Ok(None) => {}
        // Cut below the mark: a full check names the first bad line, else the cut is after the last whole one.
        Err(_) => {
            w.catch_up()?;
            return Err(VathiDbError::AccessLogTampered(w.head.count));
        }
    }
    w.catch_up()?;
    let _ = seal(w, true);
    Ok(())
}
