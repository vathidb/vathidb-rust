//! Signed access log: one JSON line per read or admin action, hash-chained and signed with
//! Ed25519 and ML-DSA-65, so a changed, removed or reordered line is caught.

pub(crate) mod checked_mark;
pub(crate) mod epoch_mark;
mod lines;

use lines::keep_whole_lines;

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::VathiDbError;
use crate::signing::{self, Identity, PublicSigner};
use crate::store::lock::FileLock;

const CONTEXT: &[u8] = b"vathidb access log v1";

/// One logged action. `detail` is encrypted with the database's key; the rest is readable.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Position in the log, from 0.
    pub seq: u64,
    /// Seconds since the Unix epoch, from this machine's clock.
    pub time: u64,
    /// What was done, such as `get` or `change_password`.
    pub action: String,
    /// What it was done to, encrypted, in hex.
    pub detail: String,
    /// SHA-256 of the previous line in hex; zeros for the first line.
    pub prev: String,
    /// Ed25519 signature in hex.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
    /// ML-DSA-65 signature in hex.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pq_sig: String,
}

impl Event {
    /// The line without its signatures: what both signatures cover.
    fn signed_bytes(&self) -> Vec<u8> {
        let unsigned = Event {
            sig: String::new(),
            pq_sig: String::new(),
            ..self.clone()
        };
        serde_json::to_vec(&unsigned).unwrap_or_default()
    }

    fn signed_by(&self, signer: &PublicSigner) -> bool {
        let msg = self.signed_bytes();
        // Lower case only, so each line has one spelling and its hash can't be changed.
        let ed = crate::encoding::decode_hex::<64>(&self.sig);
        let pq = crate::encoding::decode_hex_vec(&self.pq_sig).unwrap_or_default();
        ed.is_some_and(|s| signing::verify(&signer.ed25519, &msg, &s))
            && signing::pq::verify(&signer.ml_dsa, &msg, &pq, CONTEXT)
    }
}

/// Entry count and hash of the last line. Keep a copy elsewhere to catch a cut-off tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogHead {
    /// Number of lines.
    pub count: u64,
    /// SHA-256 of the last line; zeros for an empty log.
    pub hash: [u8; 32],
}

const EMPTY: LogHead = LogHead {
    count: 0,
    hash: [0; 32],
};

impl LogHead {
    /// The head once `line` follows.
    fn after(self, line: &[u8]) -> Self {
        LogHead {
            count: self.count + 1,
            hash: Sha256::digest(line).into(),
        }
    }
}

/// The action of the line that starts a key epoch, signed by that epoch's owner.
pub const KEY_EPOCH: &str = "key_epoch";

/// Check every line's position, chain link and both signatures against `signer`. A last line
/// that a crash cut short is left out. After a key rotation or a level upgrade use
/// `verify_access_log_epochs` with `Store::access_log_signers`.
pub fn verify_access_log(
    path: &Path,
    signer: &PublicSigner,
) -> Result<(Vec<Event>, LogHead), VathiDbError> {
    let (events, head) = verify_access_log_epochs(path, std::slice::from_ref(signer))?;
    Ok((events.into_iter().map(|(e, _)| e).collect(), head))
}

/// Like `verify_access_log`, with each key epoch's owner in order: lines are signed by one
/// owner until a `key_epoch` line signed by a later one, and each event comes with its epoch.
pub fn verify_access_log_epochs(
    path: &Path,
    signers: &[PublicSigner],
) -> Result<(Vec<(Event, usize)>, LogHead), VathiDbError> {
    let mut bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    keep_whole_lines(&mut bytes, EMPTY.count)?;
    let (events, head, _) = check(&bytes, signers, EMPTY, 0)?;
    Ok((events, head))
}

/// The events checked with their epochs, the head after them and the epoch reached.
type Checked = (Vec<(Event, usize)>, LogHead, usize);

/// Check newline-ended lines that follow `head`, written in epoch `at` or later.
fn check(
    lines: &[u8],
    signers: &[PublicSigner],
    mut head: LogHead,
    mut at: usize,
) -> Result<Checked, VathiDbError> {
    let mut events = Vec::new();
    for line in lines.split_inclusive(|&b| b == b'\n') {
        let line = &line[..line.len() - 1];
        let event = serde_json::from_slice(line)
            .ok()
            .filter(|e: &Event| e.seq == head.count && e.prev == hex::encode(head.hash))
            // Only the exact text the writer produces: no added fields, spaces or reordering.
            .filter(|e| serde_json::to_vec(e).is_ok_and(|exact| exact == line))
            .ok_or(VathiDbError::AccessLogTampered(head.count))?;
        // Once a later owner starts an epoch, the earlier ones can no longer add lines.
        let later = |e: &Event| (at + 1..signers.len()).find(|&j| e.signed_by(&signers[j]));
        at = match signers.get(at) {
            Some(s) if event.signed_by(s) => Some(at),
            _ if event.action == KEY_EPOCH => later(&event),
            _ => None,
        }
        .ok_or(VathiDbError::AccessLogTampered(head.count))?;
        head = head.after(line);
        events.push((event, at));
    }
    Ok((events, head, at))
}

/// Appends signed lines to a log. Several writers may share one log: each append takes the
/// log's lock and first checks the lines added since this writer last looked.
pub(crate) struct Writer {
    path: PathBuf,
    head: LogHead,
    /// Bytes of the file checked so far; always ends after a newline.
    checked: u64,
    /// Each key epoch's owner, and the epoch the log has reached.
    signers: Vec<PublicSigner>,
    epoch: usize,
    seal: checked_mark::Sealer,
}

impl Writer {
    pub fn open(
        path: &Path,
        signers: Vec<PublicSigner>,
        mark: &crate::crypto::Key,
    ) -> Result<Self, VathiDbError> {
        let mut writer = Writer {
            path: path.to_path_buf(),
            head: EMPTY,
            checked: 0,
            signers,
            epoch: 0,
            seal: checked_mark::Sealer::new(mark),
        };
        let _lock = FileLock::acquire(path)?;
        checked_mark::resume(&mut writer, mark)?;
        Ok(writer)
    }

    /// Every key epoch's owner, after a key rotation added one.
    pub fn set_signers(&mut self, signers: Vec<PublicSigner>) {
        self.signers = signers;
    }

    /// The log's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The epoch the log has reached and its number of lines.
    pub fn reached(&self) -> (usize, u64) {
        (self.epoch, self.head.count)
    }

    /// True if the log has not yet reached the newest epoch: its owner should log `KEY_EPOCH`.
    pub fn behind(&self) -> bool {
        self.epoch + 1 < self.signers.len()
    }

    /// Check the lines other writers added, and leave the file ending after a whole line.
    fn catch_up(&mut self) -> Result<File, VathiDbError> {
        let mut file = crate::store::lock::private(&self.path)?;
        if file.metadata()?.len() < self.checked {
            return Err(VathiDbError::AccessLogTampered(self.head.count));
        }
        file.seek(SeekFrom::Start(self.checked))?;
        let mut added = Vec::new();
        file.read_to_end(&mut added)?;
        let found = added.len();
        keep_whole_lines(&mut added, self.head.count)?;
        let (_, head, epoch) = check(&added, &self.signers, self.head, self.epoch)?;
        self.seal.add(&added);
        let end = self.checked + added.len() as u64;
        match added.len().cmp(&found) {
            Ordering::Less => file.set_len(end)?,
            Ordering::Equal => {}
            Ordering::Greater => file.write_all(b"\n")?,
        }
        file.seek(SeekFrom::Start(end))?;
        (self.head, self.checked, self.epoch) = (head, end, epoch);
        Ok(file)
    }

    /// Sign with the newest epoch's owner and append one line, and flush it to disk before
    /// returning. `detail` seals the line's detail for its position in the log.
    pub fn append(
        &mut self,
        id: &Identity,
        action: &str,
        detail: impl FnOnce(u64) -> Result<String, VathiDbError>,
    ) -> Result<(), VathiDbError> {
        let _lock = FileLock::acquire(&self.path)?;
        let mut file = self.catch_up()?;
        if self.behind() && action != KEY_EPOCH {
            return Err(VathiDbError::AccessLogTampered(self.head.count));
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut event = Event {
            seq: self.head.count,
            time,
            action: action.into(),
            detail: detail(self.head.count)?,
            prev: hex::encode(self.head.hash),
            sig: String::new(),
            pq_sig: String::new(),
        };
        let msg = event.signed_bytes();
        event.sig = hex::encode(id.sign(&msg));
        event.pq_sig = hex::encode(id.sign_pq(&msg, CONTEXT));
        let text = serde_json::to_string(&event).map_err(|_| VathiDbError::Encrypt)?;
        let line = format!("{text}\n");
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        self.seal.add(line.as_bytes());
        self.head = self.head.after(text.as_bytes());
        self.checked += line.len() as u64;
        self.epoch = self.signers.len().saturating_sub(1);
        // Sealed after every line, so cutting this session's lines is caught too; best effort.
        let _ = checked_mark::seal(self, false);
        Ok(())
    }
}
