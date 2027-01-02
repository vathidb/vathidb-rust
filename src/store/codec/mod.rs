//! Format version 8: log entries in a binary encoding with one spelling per entry, about half
//! the size of the JSON used before. Hex text is stored as raw bytes and read back as the same
//! lower-case hex, so signed messages built from it are unchanged.

mod admin;
mod wire;

use wire::{Reader, Writer};

use super::entry::Entry;
use super::seal::Seal;
use super::slots::{KeySlot, SlotKind};
use crate::VathiDbError;
use crate::chain::Record;
use crate::crypto::KdfParams;

/// First byte of each entry kind.
mod tag {
    pub const INIT: u8 = 1;
    pub const KEY_SLOT: u8 = 2;
    pub const KEY_EPOCH: u8 = 3;
    pub const SIGNER: u8 = 4;
    pub const PQ_SIGNER: u8 = 5;
    pub const SLH_SIGNER: u8 = 6;
    pub const SIGNER_RETIRED: u8 = 7;
    pub const RECORD: u8 = 8;
    pub const SEAL: u8 = 9;
    pub const COMMIT: u8 = 10;
    pub const GRANT: u8 = 11;
    pub const KEY_RAISE: u8 = 12;
    pub const COUNCIL: u8 = 13;
    pub const APPROVAL: u8 = 14;
}

/// True if `payload` is a binary entry rather than JSON, which always starts with `{`.
pub fn is_binary(payload: &[u8]) -> bool {
    payload.first().is_some_and(|&b| b != b'{')
}

/// Encode an entry.
pub fn encode(entry: &Entry) -> Result<Vec<u8>, VathiDbError> {
    let mut w = Writer::default();
    match entry {
        Entry::Init {
            version,
            salt,
            kdf,
            labels,
        } => {
            w.u8(tag::INIT);
            w.u32(*version);
            w.hex(salt)?;
            put_kdf(&mut w, kdf);
            w.opt(labels.as_deref(), Writer::str)?;
        }
        Entry::KeySlot(s) => {
            w.u8(tag::KEY_SLOT);
            w.u8(match s.kind {
                SlotKind::Password => 0,
                SlotKind::Recovery => 1,
                SlotKind::PasswordAndKeyFile => 2,
                SlotKind::Member => 3,
            });
            w.hex(&s.salt)?;
            w.opt(s.kdf.as_ref(), |w, k| {
                put_kdf(w, k);
                Ok(())
            })?;
            w.hex(&s.wrapped)?;
            w.opt(s.cipher.as_deref(), Writer::str)?;
            // Only member slots carry a ciphertext, so other slots keep their old bytes.
            if s.kind == SlotKind::Member {
                w.hex(s.kem.as_deref().ok_or(VathiDbError::Corrupt(0))?)?;
            }
        }
        Entry::KeyEpoch { since, previous } => {
            w.u8(tag::KEY_EPOCH);
            w.u64(*since);
            w.hex(previous)?;
        }
        Entry::Signer { public_key } => {
            w.u8(tag::SIGNER);
            w.hex(public_key)?;
        }
        Entry::PqSigner {
            public_key,
            ml_dsa,
            since,
        } => key_entry(&mut w, tag::PQ_SIGNER, public_key, ml_dsa, *since)?,
        Entry::SlhSigner {
            public_key,
            slh,
            since,
        } => key_entry(&mut w, tag::SLH_SIGNER, public_key, slh, *since)?,
        Entry::KeyRaise {
            public_key,
            ml_dsa,
            new_sig,
            old_sig,
        } => {
            w.u8(tag::KEY_RAISE);
            for h in [public_key, ml_dsa, new_sig, old_sig] {
                w.hex(h)?;
            }
        }
        Entry::SignerRetired { public_key, until } => {
            w.u8(tag::SIGNER_RETIRED);
            w.hex(public_key)?;
            w.u64(*until);
        }
        Entry::Grant {
            public_key,
            collections,
            since,
        } => {
            w.u8(tag::GRANT);
            w.hex(public_key)?;
            w.str(collections)?;
            w.u64(*since);
        }
        Entry::Council { .. } | Entry::Approval { .. } => admin::put(&mut w, entry)?,
        Entry::Record(r) => put_record(&mut w, r)?,
        Entry::Seal(s) => {
            w.u8(tag::SEAL);
            w.hex(&s.author)?;
            w.u64(s.first);
            w.u64(s.last);
            w.hex(&s.head)?;
            w.hex(&s.pq_signature)?;
            w.opt(s.slh_signature.as_deref(), Writer::hex)?;
        }
        Entry::Commit { tag: t, root } => {
            w.u8(tag::COMMIT);
            w.hex(t)?;
            w.opt(root.as_deref(), Writer::hex)?;
        }
    }
    Ok(w.0)
}

/// Decode an entry; anything but the one encoding `encode` gives is refused.
pub fn decode(payload: &[u8]) -> Result<Entry, VathiDbError> {
    let mut r = Reader(payload);
    let entry = match r.u8()? {
        tag::INIT => Entry::Init {
            version: r.u32()?,
            salt: r.hex()?,
            kdf: get_kdf(&mut r)?,
            labels: r.opt(Reader::str)?,
        },
        tag::KEY_SLOT => {
            let kind = match r.u8()? {
                0 => SlotKind::Password,
                1 => SlotKind::Recovery,
                2 => SlotKind::PasswordAndKeyFile,
                3 => SlotKind::Member,
                _ => return Err(VathiDbError::Corrupt(0)),
            };
            Entry::KeySlot(KeySlot {
                kind,
                salt: r.hex()?,
                kdf: r.opt(get_kdf)?,
                wrapped: r.hex()?,
                cipher: r.opt(Reader::str)?,
                kem: match kind {
                    SlotKind::Member => Some(r.hex()?),
                    _ => None,
                },
            })
        }
        tag::KEY_EPOCH => Entry::KeyEpoch {
            since: r.u64()?,
            previous: r.hex()?,
        },
        tag::SIGNER => Entry::Signer {
            public_key: r.hex()?,
        },
        tag::PQ_SIGNER => Entry::PqSigner {
            public_key: r.hex()?,
            ml_dsa: r.hex()?,
            since: r.u64()?,
        },
        tag::SLH_SIGNER => Entry::SlhSigner {
            public_key: r.hex()?,
            slh: r.hex()?,
            since: r.u64()?,
        },
        tag::KEY_RAISE => Entry::KeyRaise {
            public_key: r.hex()?,
            ml_dsa: r.hex()?,
            new_sig: r.hex()?,
            old_sig: r.hex()?,
        },
        tag::SIGNER_RETIRED => Entry::SignerRetired {
            public_key: r.hex()?,
            until: r.u64()?,
        },
        tag::GRANT => Entry::Grant {
            public_key: r.hex()?,
            collections: r.str()?,
            since: r.u64()?,
        },
        t @ (tag::COUNCIL | tag::APPROVAL) => admin::get(t, &mut r)?,
        tag::RECORD => Entry::Record(std::sync::Arc::new(get_record(&mut r)?)),
        tag::SEAL => Entry::Seal(Seal {
            author: r.hex()?,
            first: r.u64()?,
            last: r.u64()?,
            head: r.hex()?,
            pq_signature: r.hex()?,
            slh_signature: r.opt(Reader::hex)?,
        }),
        tag::COMMIT => Entry::Commit {
            tag: r.hex()?,
            root: r.opt(Reader::hex)?,
        },
        _ => return Err(VathiDbError::Corrupt(0)),
    };
    r.finish()?;
    Ok(entry)
}

fn key_entry(w: &mut Writer, t: u8, ed: &str, key: &str, since: u64) -> Result<(), VathiDbError> {
    w.u8(t);
    w.hex(ed)?;
    w.hex(key)?;
    w.u64(since);
    Ok(())
}

fn put_kdf(w: &mut Writer, k: &KdfParams) {
    w.u32(k.memory_kib);
    w.u32(k.iterations);
    w.u32(k.parallelism);
}

fn get_kdf(r: &mut Reader<'_>) -> Result<KdfParams, VathiDbError> {
    Ok(KdfParams {
        memory_kib: r.u32()?,
        iterations: r.u32()?,
        parallelism: r.u32()?,
    })
}

/// Room for a record's signatures and other fields, beside its ciphertext.
const RECORD_EXTRA: usize = 64 * 1024;

fn put_record(w: &mut Writer, r: &Record) -> Result<(), VathiDbError> {
    // Sized once: growing past a large ciphertext would briefly need twice its memory.
    w.0.reserve(r.ciphertext.len() / 2 + RECORD_EXTRA);
    w.u8(tag::RECORD);
    w.u64(r.id);
    w.hex(&r.prev_hash)?;
    w.hex(&r.ciphertext)?;
    w.hex(&r.author)?;
    w.hex(&r.signature)?;
    w.opt(r.pq_signature.as_deref(), Writer::hex)?;
    w.opt(r.slh_signature.as_deref(), Writer::hex)?;
    w.opt(r.db.as_deref(), Writer::hex)?;
    w.opt(r.labels.as_deref(), Writer::str)?;
    w.opt(r.cipher.as_deref(), Writer::str)?;
    w.opt(r.time, |w, t| {
        w.u64(t);
        Ok(())
    })
}

fn get_record(r: &mut Reader<'_>) -> Result<Record, VathiDbError> {
    Ok(Record {
        id: r.u64()?,
        prev_hash: r.hex()?,
        ciphertext: r.hex()?,
        author: r.hex()?,
        signature: r.hex()?,
        pq_signature: r.opt(Reader::hex)?,
        slh_signature: r.opt(Reader::hex)?,
        db: r.opt(Reader::hex)?,
        labels: r.opt(Reader::str)?,
        cipher: r.opt(Reader::str)?,
        time: r.opt(Reader::u64)?,
        kept_hash: None,
        kept_at: None,
    })
}
