//! Append-only log file: each entry is framed with its length and CRC-32 checksums, so a write
//! cut short is told apart from damage.

use std::path::Path;

use super::on_disk::OnDisk;
use super::storage::Storage;
use crate::encoding::crc32;
use crate::{Labels, VathiDbError};

/// Length of the magic bytes at the start of every log file.
pub const MAGIC_LEN: usize = 8;

/// How the frames of a log file are laid out, fixed by its magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Frames {
    /// `[len][crc32 of payload][payload]`: files written before frame headers were checked.
    Plain,
    /// `[len][crc32 of payload][crc32 of the 8 bytes before][payload]`.
    #[default]
    Checked,
}

impl Frames {
    fn header(self) -> usize {
        match self {
            Frames::Plain => 8,
            Frames::Checked => 12,
        }
    }

    /// The layout and name set a log file starts with, or `None` if it is not a log file.
    pub fn of(bytes: &[u8]) -> Option<(Frames, Labels)> {
        Labels::ALL.iter().find_map(|&l| {
            let start = bytes.get(..MAGIC_LEN)?;
            if start == l.log_magic() {
                Some((Frames::Plain, l))
            } else {
                (start == l.checked_log_magic()).then_some((Frames::Checked, l))
            }
        })
    }

    /// The magic for a new file in this layout.
    pub fn magic(self, labels: Labels) -> &'static [u8; MAGIC_LEN] {
        match self {
            Frames::Plain => labels.log_magic(),
            Frames::Checked => labels.checked_log_magic(),
        }
    }

    /// One framed entry.
    pub fn frame(self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header() + payload.len());
        self.frame_into(payload, &mut out);
        out
    }

    /// Append `payload`, framed, to `out`.
    fn frame_into(self, payload: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend((payload.len() as u32).to_le_bytes());
        out.extend(crc32::hash(payload).to_le_bytes());
        if self == Frames::Checked {
            let check = crc32::hash(&out[start..]);
            out.extend(check.to_le_bytes());
        }
        out.extend(payload);
    }
}

/// One entry read back from the log, with the file offset just after it.
pub struct Frame<'a> {
    pub payload: &'a [u8],
    pub end: u64,
}

/// Fail unless the magic names the same format name as the `init` entry, and a log of
/// version 8 or later uses checked frame headers.
pub fn check_layout(bytes: &[u8], version: u32, labels: Labels) -> Result<(), VathiDbError> {
    match Frames::of(bytes) {
        Some((frames, named)) if named == labels && (version < 8 || frames == Frames::Checked) => {
            Ok(())
        }
        _ => Err(VathiDbError::Corrupt(0)),
    }
}

/// True if `bytes` start with any log magic.
pub fn has_magic(bytes: &[u8]) -> bool {
    Frames::of(bytes).is_some()
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default())
}

/// Shortest run of zero bytes at the end taken for pages a crash left unwritten.
pub const MIN_ZEROS: usize = 8;

/// Disk sector size: a lost write leaves zeros from a sector boundary to the end.
const SECTOR: usize = 512;

/// Whether a run of `run` zero bytes ending a file of `len` bytes can be a crash's unwritten
/// pages: `MIN_ZEROS` or more, or everything after the last sector boundary.
pub fn crash_zeros(len: usize, run: usize) -> bool {
    let tail = match len % SECTOR {
        0 => SECTOR,
        t => t,
    };
    run > 0 && run >= MIN_ZEROS.min(tail)
}

/// Every complete frame. A write cut short at the end is ignored; any other damage is an error.
pub fn parse(bytes: &[u8]) -> Result<Vec<Frame<'_>>, VathiDbError> {
    let (frames, _) = Frames::of(bytes).ok_or(VathiDbError::Corrupt(0))?;
    // An entry may end in a few zero bytes, so a short run counts only from a sector boundary.
    let run = bytes.iter().rev().take_while(|&&b| b == 0).count();
    let zeros = match crash_zeros(bytes.len(), run) {
        true => bytes.len() - run,
        false => bytes.len(),
    };
    let mut pos = MAGIC_LEN;
    let mut out = Vec::new();
    while bytes.len() - pos >= frames.header() {
        let start = pos + frames.header();
        let torn = |end: usize| frames == Frames::Plain || end > zeros;
        if frames == Frames::Checked && crc32::hash(&bytes[pos..pos + 8]) != u32_at(bytes, pos + 8)
        {
            if torn(start) {
                break;
            }
            return Err(VathiDbError::Corrupt(pos as u64));
        }
        let len = u32_at(bytes, pos) as usize;
        let Some(end) = start.checked_add(len).filter(|&e| e <= bytes.len()) else {
            // A crash can't leave a commit after the start of the frame it cut: this is damage.
            if frames == Frames::Plain && holds_commit(bytes.get(start + 1..).unwrap_or_default()) {
                return Err(VathiDbError::Corrupt(pos as u64));
            }
            break; // The last frame was cut short.
        };
        if crc32::hash(&bytes[start..end]) != u32_at(bytes, pos + 4) {
            // Partly written, or zeroed from inside it on by a crash, or a lost short last page.
            let last_lost = end == bytes.len() && run > 0;
            if (end == bytes.len() || frames == Frames::Checked) && (torn(end) || last_lost) {
                break;
            }
            return Err(VathiDbError::Corrupt(pos as u64));
        }
        out.push(Frame {
            payload: &bytes[start..end],
            end: end as u64,
        });
        pos = end;
    }
    Ok(out)
}

/// True if `bytes` hold a commit entry, as old (JSON) frames spell it.
fn holds_commit(bytes: &[u8]) -> bool {
    let commit = br#"{"type":"commit""#;
    bytes.windows(commit.len()).any(|w| w == commit)
}

/// Where each payload starts once framed one after another from `pos`.
pub fn starts(frames: Frames, mut pos: u64, payloads: &[Vec<u8>]) -> Vec<u64> {
    let mut start = |p: &Vec<u8>| {
        let at = pos + frames.header() as u64;
        pos = at + p.len() as u64;
        at
    };
    payloads.iter().map(&mut start).collect()
}

/// Write a whole new log via a temp file and rename, so a crash never leaves a half-written file;
/// the caller syncs the folder. An error means the old file is still in place. Also returns
/// the bytes written.
pub fn create(
    disk: &dyn Storage,
    path: &Path,
    labels: Labels,
    payloads: &[Vec<u8>],
) -> Result<(OnDisk, Vec<u8>), VathiDbError> {
    let frames = Frames::Checked;
    let mut bytes = frames.magic(labels).to_vec();
    bytes.extend(framed(frames, payloads));
    disk.create(path, &bytes)?;
    Ok((OnDisk::new(bytes.len() as u64, &bytes), bytes))
}

/// Drop anything after `committed` (an unfinished write) and append the frames; the caller
/// syncs. A failed write is cut back to `committed`, so no partial entry stays behind.
pub fn append(
    disk: &dyn Storage,
    path: &Path,
    committed: u64,
    bytes: &[u8],
) -> Result<OnDisk, VathiDbError> {
    disk.set_len(path, committed)?;
    if let Err(e) = disk.write_at(path, committed, bytes) {
        let _ = disk.set_len(path, committed);
        return Err(e.into());
    }
    Ok(OnDisk::new(committed + bytes.len() as u64, bytes))
}

/// The bytes of `payloads` framed one after another.
pub fn framed(frames: Frames, payloads: &[Vec<u8>]) -> Vec<u8> {
    let size = payloads.iter().map(|p| frames.header() + p.len()).sum();
    // One buffer of the final size: growing it would briefly need twice the memory.
    let mut out = Vec::with_capacity(size);
    payloads.iter().for_each(|p| frames.frame_into(p, &mut out));
    out
}

#[cfg(test)]
mod tests;
