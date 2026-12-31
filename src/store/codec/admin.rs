//! Binary encoding of the k-of-n owner signing entries.

use super::tag;
use super::wire::{Reader, Writer};
use crate::VathiDbError;
use crate::store::entry::Entry;

pub fn put(w: &mut Writer, entry: &Entry) -> Result<(), VathiDbError> {
    match entry {
        Entry::Council {
            members,
            k,
            counts,
            state,
        } => {
            w.u8(tag::COUNCIL);
            w.str(members)?;
            w.u32(*k);
            w.str(counts)?;
            w.hex(state)
        }
        Entry::Approval { action, signatures } => {
            w.u8(tag::APPROVAL);
            w.str(action)?;
            w.str(signatures)
        }
        _ => Err(VathiDbError::Corrupt(0)),
    }
}

pub fn get(t: u8, r: &mut Reader<'_>) -> Result<Entry, VathiDbError> {
    Ok(match t {
        tag::COUNCIL => Entry::Council {
            members: r.str()?,
            k: r.u32()?,
            counts: r.str()?,
            state: r.hex()?,
        },
        _ => Entry::Approval {
            action: r.str()?,
            signatures: r.str()?,
        },
    })
}
