//! The authenticated header: settings, trusted signers, record count and head hash under one HMAC tag.

use super::signers::{self, PqSigner, SignerKey};
use super::slots::{self, KeySlot};
use crate::crypto::{self, KdfParams};
use crate::encoding::decode_hex_vec;
use crate::encoding::encode_keys;
use crate::{Labels, VathiDbError};

/// Everything the header tag covers.
pub struct Header<'a> {
    pub labels: Labels,
    pub version: u32,
    pub kdf: &'a KdfParams,
    pub salt: &'a [u8],
    pub trusted: &'a [[u8; 32]],
    pub pq: &'a [PqSigner],
    pub slh: &'a [SignerKey],
    pub retired: &'a [SignerKey],
    pub grants: &'a [super::grants::Grant],
    pub councils: &'a [super::council::Council],
    pub approvals: &'a [super::council::Approval],
    pub slots: &'a [KeySlot],
    /// Canonical text of the key epochs; empty if the keys were never rotated.
    pub epochs: String,
    pub count: usize,
    pub head: [u8; 32],
    /// Merkle root of every record; commits from before roots have none.
    pub root: Option<[u8; 32]>,
}

impl Header<'_> {
    /// Canonical bytes; count and head make dropped records detectable.
    fn bytes(&self) -> Vec<u8> {
        // Version 1 had no settings field; later versions authenticate the settings too.
        let kdf = match self.version {
            1 => String::new(),
            _ => format!("|kdf={}", self.kdf.label()),
        };
        // Version 4 added post-quantum signer keys.
        let pq = match self.version {
            0..=3 => String::new(),
            _ => format!("|pq={}", signers::label(self.pq)),
        };
        // Version 5 added key slots.
        let slots = match self.version {
            0..=4 => String::new(),
            _ => format!("|slots={}", slots::label(self.slots)),
        };
        // Version 7 added SLH-DSA signer keys.
        let slh = match self.version {
            0..=6 => String::new(),
            _ => format!("|slh={}", signers::label(self.slh)),
        };
        // Key epochs appear only once the keys were rotated, so older headers are unchanged.
        let epochs = match self.epochs.as_str() {
            "" => String::new(),
            e => format!("|epochs={e}"),
        };
        // Likewise for retired signers.
        let retired = match self.retired {
            [] => String::new(),
            r => format!("|retired={}", super::retire::label(r)),
        };
        // Likewise for grants.
        let retired = match self.grants {
            [] => retired,
            g => format!("{retired}|grants={}", super::grants::label(g)),
        };
        // Likewise for k-of-n owner signing.
        let retired = match (self.councils, self.approvals) {
            ([], []) => retired,
            (c, a) => format!("{retired}|council={}", super::council_check::label(c, a)),
        };
        let root = self
            .root
            .map(|r| format!("|root={}", hex::encode(r)))
            .unwrap_or_default();
        format!(
            "{}|v{}{kdf}|salt={}{slots}{epochs}|signers={}{pq}{slh}{retired}|count={}|head={}{root}",
            self.labels.name(),
            self.version,
            hex::encode(self.salt),
            encode_keys(self.trusted).join(","),
            self.count,
            hex::encode(self.head),
        )
        .into_bytes()
    }

    /// Compute the hex tag for this header.
    pub fn seal(&self, mac_key: &[u8; 32]) -> Result<String, VathiDbError> {
        Ok(hex::encode(crypto::mac(mac_key, &self.bytes())?))
    }

    /// Fail with `Authentication` unless `tag_hex` matches this header.
    pub fn check(&self, mac_key: &[u8; 32], tag_hex: &str) -> Result<(), VathiDbError> {
        let tag = decode_hex_vec(tag_hex).ok_or(VathiDbError::Authentication)?;
        crypto::mac_verify(mac_key, &self.bytes(), &tag)
    }
}

impl super::Store {
    pub(super) fn header(&self, version: u32) -> Header<'_> {
        Header {
            labels: self.keys.labels,
            version,
            kdf: &self.kdf,
            salt: &self.salt,
            trusted: &self.trusted,
            pq: &self.pq,
            slh: &self.slh,
            retired: &self.retired,
            grants: &self.grants,
            councils: &self.council.councils,
            approvals: &self.council.approvals,
            slots: &self.slots,
            epochs: super::epochs::label(
                self.epochs.iter().map(|e| (e.since, e.previous.as_str())),
            ),
            count: self.records.len(),
            head: self.head(),
            root: None,
        }
    }
}
