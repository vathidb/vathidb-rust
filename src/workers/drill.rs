//! Attacks a copy of the database in memory, the way a writer without keys would, and checks
//! that every change is caught. The file itself is only read.

use std::path::PathBuf;

use super::Worker;
use crate::VathiDbError;
use crate::crypto::random_bytes;
use crate::store::log::{self, Frames, MAGIC_LEN};
use crate::store::{Audit, audit_bytes};

/// Changes on each pass, unless set with `rounds`.
pub const DEFAULT_ROUNDS: usize = 16;

/// Flips one random bit per round and fixes the frame checksum, as an attacker would, then
/// requires the keyless audit to reject the copy or to read exactly the same history.
pub struct TamperDrill {
    path: PathBuf,
    rounds: usize,
}

impl TamperDrill {
    /// A drill against the database at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        TamperDrill {
            path: path.into(),
            rounds: DEFAULT_ROUNDS,
        }
    }

    /// How many changes to try on each pass.
    pub fn rounds(mut self, rounds: usize) -> Self {
        self.rounds = rounds.max(1);
        self
    }
}

impl Worker for TamperDrill {
    fn name(&self) -> &'static str {
        "tamper-drill"
    }

    fn run(&mut self) -> Result<String, VathiDbError> {
        let bytes = crate::store::read_regular(&self.path)?;
        let original = audit_bytes(&bytes)?;
        // Formats 1 and 2 are one JSON text with no frames: the whole file is the payload.
        let framed = Frames::of(&bytes).is_some();
        let mut payloads: Vec<Vec<u8>> = match framed {
            true => log::parse(&bytes)?
                .into_iter()
                .map(|f| f.payload.to_vec())
                .collect(),
            false => vec![bytes.clone()],
        };
        let (mut rejected, mut harmless, mut for_open) = (0, 0, 0);
        for _ in 0..self.rounds {
            let (frame, bit) = pick(&payloads);
            payloads[frame][bit / 8] ^= 1 << (bit % 8);
            let copy = match framed {
                true => rebuild(&bytes, &payloads),
                false => payloads[0].clone(),
            };
            payloads[frame][bit / 8] ^= 1 << (bit % 8);
            match audit_bytes(&copy) {
                Err(_) => rejected += 1,
                Ok(a) if a.hashes != original.hashes => {
                    return Err(VathiDbError::TamperUndetected {
                        frame: frame as u64,
                        bit: bit as u64,
                    });
                }
                Ok(a) if same(&a, &original) => harmless += 1,
                // Signer keys and key slots are bound by the header tag, which needs the password.
                Ok(_) => for_open += 1,
            }
        }
        Ok(format!(
            "ok: {} change(s) tried, {rejected} rejected, {harmless} left the history unchanged, \
             {for_open} changed only what a full open checks",
            self.rounds
        ))
    }
}

/// A random frame, and a random bit in its payload.
fn pick(payloads: &[Vec<u8>]) -> (usize, usize) {
    let r = |n: usize| (u64::from_le_bytes(random_bytes::<8>()) % n as u64) as usize;
    let frame = r(payloads.len());
    (frame, r(payloads[frame].len() * 8))
}

/// The same file with these payloads, framed in its own layout.
fn rebuild(bytes: &[u8], payloads: &[Vec<u8>]) -> Vec<u8> {
    let frames = Frames::of(bytes).map_or_else(Default::default, |(f, _)| f);
    let mut out = bytes[..MAGIC_LEN].to_vec();
    payloads.iter().for_each(|p| out.extend(frames.frame(p)));
    out
}

/// The same records, signers with their keys, and key slots: nothing a reader sees changed.
fn same(a: &Audit, b: &Audit) -> bool {
    a.hashes == b.hashes && a.signers == b.signers && a.slots == b.slots
}
