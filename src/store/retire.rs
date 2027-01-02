//! Retiring a signer: records it signs from a set position on are refused, earlier ones still
//! verify. The retirement is a committed log entry, covered by the header tag.

use std::sync::Arc;

use super::Store;
use super::entry::Entry;
use super::signers::{self, SignerKey};
use crate::VathiDbError;
use crate::chain::Record;
use crate::encoding::decode_hex;

impl Store {
    /// Refuse every record `public_key` signs from now on; records it already signed still
    /// verify. The current owner identity can't be retired: rotate the keys first.
    pub fn retire_signer(&mut self, public_key: &[u8; 32]) -> Result<(), VathiDbError> {
        if !self.is_trusted(public_key) {
            return Err(VathiDbError::UntrustedSigner(hex::encode(public_key)));
        }
        if self.owner_identity().public_key() == *public_key {
            return Err(VathiDbError::OwnerCannotRetire);
        }
        if self.is_retired(public_key) {
            return Ok(());
        }
        let until = self.records.len() as u64;
        let (saved, saved_disk) = (self.retired.len(), self.disk);
        self.retired.push(SignerKey {
            ed25519: *public_key,
            key: Vec::new(),
            since: until,
        });
        let entry = Entry::SignerRetired {
            public_key: hex::encode(public_key),
            until,
        };
        self.write_change(vec![entry]).inspect_err(|_| {
            if self.disk == saved_disk {
                self.retired.truncate(saved);
            }
        })
    }

    /// True if this signer was retired and can no longer sign.
    pub fn is_retired(&self, public_key: &[u8; 32]) -> bool {
        signers::has_key(&self.retired, public_key)
    }
}

/// Fail if a record from index `from` on is signed by a key retired before it.
pub(super) fn check(
    records: &[Arc<Record>],
    from: usize,
    retired: &[SignerKey],
) -> Result<(), VathiDbError> {
    if retired.is_empty() {
        return Ok(());
    }
    for r in records.iter().skip(from) {
        let author = decode_hex::<32>(&r.author).ok_or(VathiDbError::BadSignature(r.id))?;
        if signers::key_for(retired, &author, r.id).is_some() {
            return Err(VathiDbError::RetiredSigner(r.author.clone()));
        }
    }
    Ok(())
}

/// Canonical text for the header tag: each retired signer and the record it stops at.
pub(super) fn label(retired: &[SignerKey]) -> String {
    retired
        .iter()
        .map(|s| format!("{}:{}", hex::encode(s.ed25519), s.since))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
#[path = "retire_tests.rs"]
mod tests;
