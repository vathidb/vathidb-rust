//! The kinds of entries in the log. A `Commit` ends every change and carries the header tag.

use serde::{Deserialize, Serialize};

use super::seal::Seal;
use super::slots::KeySlot;
use crate::VathiDbError;
use crate::chain::Record;
use crate::crypto::KdfParams;

/// One log entry, stored in binary inside a frame (as JSON before version 8).
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum Entry {
    /// Always first: format version, salt and Argon2id settings.
    Init {
        version: u32,
        salt: String,
        kdf: KdfParams,
        /// The name the format is bound to; absent on files created before the rename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        labels: Option<String>,
    },
    /// The root secret, encrypted for one password or recovery key (format version 5 on).
    KeySlot(KeySlot),
    /// New keys for records from `since` on; `previous` is the old root, encrypted with them.
    KeyEpoch { since: u64, previous: String },
    /// A public key allowed to sign records.
    Signer { public_key: String },
    /// A trusted signer's ML-DSA-65 key, required on its records from `since` on.
    PqSigner {
        public_key: String,
        ml_dsa: String,
        since: u64,
    },
    /// Proof that a signer holds the stronger ML-DSA key in the `PqSigner` entry right after it.
    KeyRaise {
        public_key: String,
        ml_dsa: String,
        new_sig: String,
        old_sig: String,
    },
    /// A trusted signer's SLH-DSA key, required on its records from `since` on.
    SlhSigner {
        public_key: String,
        slh: String,
        since: u64,
    },
    /// A trusted signer whose records from `until` on are refused.
    SignerRetired { public_key: String, until: u64 },
    /// A trusted signer limited to documents in `collections`, one per line, from `since`.
    Grant {
        public_key: String,
        collections: String,
        since: u64,
    },
    /// k-of-n owner signing: member keys one per line, k, and the admin state it took over.
    Council {
        members: String,
        k: u32,
        counts: String,
        state: String,
    },
    /// Council members' signatures over one admin change, one per line.
    Approval { action: String, signatures: String },
    /// One encrypted, signed record.
    Record(std::sync::Arc<Record>),
    /// One author's post-quantum signatures over a batch of its records.
    Seal(Seal),
    /// Ends a change; the HMAC tag covers the whole state up to here, including the Merkle
    /// root of every record, which commits written before roots were added do not have.
    Commit {
        tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root: Option<String>,
    },
}

/// One log entry as JSON, whichever encoding the file uses; for tools that inspect logs.
pub fn entry_to_json(payload: &[u8]) -> Result<serde_json::Value, VathiDbError> {
    Ok(serde_json::to_value(Entry::decode(payload)?)?)
}

/// A JSON entry in the binary encoding of format version 8.
pub fn entry_from_json(value: &serde_json::Value) -> Result<Vec<u8>, VathiDbError> {
    serde_json::from_value::<Entry>(value.clone())?.encode()
}

impl Entry {
    /// Serialize for a log frame, in the binary encoding of format version 8.
    pub fn encode(&self) -> Result<Vec<u8>, VathiDbError> {
        super::codec::encode(self)
    }

    /// Parse a log frame: binary from version 8 on, JSON before.
    pub fn decode(bytes: &[u8]) -> Result<Self, VathiDbError> {
        match super::codec::is_binary(bytes) {
            true => super::codec::decode(bytes),
            false => Ok(serde_json::from_slice(bytes)?),
        }
    }
}
