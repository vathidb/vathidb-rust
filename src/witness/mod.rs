//! A rollback witness: a small service, run on another machine, that keeps each database's
//! anchor and refuses any that would move it backwards, so restoring an older copy of a
//! database is caught even by someone who can also replace the local anchor files.
//!
//! By default a connection starts with a post-quantum exchange (`PQ`, see `channel`) and the
//! request and answer below then travel encrypted; a client may also send them in the clear.
//! The protocol is one line each way per connection, UTF-8:
//! - `LOAD <salt> [<nonce>]`: answered by `FOUND <anchor>` or `NONE`. With a nonce (32 bytes in
//!   hex) the answer ends with a space and the witness's signature over the salt, the nonce and
//!   what it found, so a pinned client can tell the real witness from an impostor.
//! - `SAVE <salt> <anchor> [<proof>]`: answered by `OK`, by `OK <cosignature>` when the anchor
//!   carries a Merkle root, or by `NEED <count>` when the witness wants a consistency proof
//!   from the `count` records it saw (hashes in hex, separated by commas; `-` for none).
//! - `KEY`: answered by `KEY <ed25519> <ml-dsa>`, the keys cosignatures are checked with.
//!
//! Any request can be answered by `ERR <reason>`. The salt is lowercase hex and the anchor is
//! the one-line JSON the store writes. Once a witness holds a Merkle root it accepts only
//! histories that extend it, so a rewritten history with more records is refused too, and its
//! cosignature (Ed25519 and ML-DSA-65 over the salt, count and root) is evidence of what it
//! saw. The witness can't check an anchor's MAC (it has no database keys) and does not
//! authenticate clients, so run it where only trusted machines can reach it; a client that can
//! reach it can deny service by saving a higher count, but can't make a database accept an
//! older copy of itself. Only a pinned client (`WitnessAnchor::pinned`) checks that answers
//! come from the witness; an unpinned one trusts whoever answers at the address.

mod book;
mod channel;
mod client;
mod cosign;
mod enrol;
pub mod handover;
pub mod note;
mod policy;
pub mod public_log;
mod quorum;
mod reply;
mod seed;
mod seen;
mod server;
mod timed;

pub use book::{Book, Saved};
pub use client::{WitnessAnchor, fetch_key};
pub use cosign::{Cosignature, decode_key, encode_key, witness_name, witness_vkey};
pub use enrol::enrol;
pub use policy::TrustPolicy;
pub use quorum::{QuorumAnchor, Witness};
pub use server::serve;

use std::io::{self, BufRead, BufReader, Read};

/// Longest request or answer line accepted, in bytes.
pub const MAX_LINE: usize = 32 * 1024;

/// A proof as sent on the wire.
fn format_proof(path: &[[u8; 32]]) -> String {
    match path.is_empty() {
        true => "-".into(),
        false => path.iter().map(hex::encode).collect::<Vec<_>>().join(","),
    }
}

/// The hashes of a proof sent on the wire.
fn parse_proof(s: &str) -> Result<Vec<[u8; 32]>, crate::VathiDbError> {
    if s == "-" {
        return Ok(Vec::new());
    }
    s.split(',')
        .map(crate::encoding::decode_hex::<32>)
        .collect::<Option<_>>()
        .ok_or_else(|| crate::VathiDbError::Witness("bad proof".into()))
}

/// One line without its newline; `None` if it is longer than `MAX_LINE` or not ended.
fn read_line(from: impl Read) -> io::Result<Option<String>> {
    let mut line = String::new();
    BufReader::new(from.take(MAX_LINE as u64 + 1)).read_line(&mut line)?;
    Ok(line
        .strip_suffix('\n')
        .filter(|l| l.len() < MAX_LINE)
        .map(str::to_owned))
}
