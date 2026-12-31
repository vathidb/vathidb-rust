//! Write permissions: the owner can limit a trusted signer to documents in chosen collections.
//! A grant is a committed log entry covered by the header tag, so it is checked on every open,
//! and it applies to the signer's records from its position on; earlier records keep theirs.

use sha2::{Digest, Sha256};

use super::Store;
use super::entry::Entry;
use super::signers::key32;
use crate::VathiDbError;
use crate::docs::op::validate_name;

/// The collections a signer may write documents in, from record `since` on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The signer's Ed25519 key.
    pub ed25519: [u8; 32],
    /// The collections it may write; it may write nothing else.
    pub collections: Vec<String>,
    /// The first record the grant applies to.
    pub since: u64,
}

impl Grant {
    /// A grant as the log stores it: one collection name per line, as no name holds a newline.
    pub(super) fn parse(key: &str, collections: &str, since: u64) -> Result<Self, VathiDbError> {
        let collections: Vec<String> = collections.split('\n').map(str::to_owned).collect();
        collections.iter().try_for_each(|c| validate_name(c))?;
        Ok(Grant {
            ed25519: key32(key)?,
            collections,
            since,
        })
    }

    pub(super) fn entry(&self) -> Entry {
        Entry::Grant {
            public_key: hex::encode(self.ed25519),
            collections: self.collections.join("\n"),
            since: self.since,
        }
    }
}

/// Canonical text for the header tag: each grant's signer, start and a hash of its collections,
/// so no name can pass for another part of the text.
pub(super) fn label(grants: &[Grant]) -> String {
    let one = |g: &Grant| {
        format!(
            "{}:{}:{}",
            hex::encode(g.ed25519),
            g.since,
            hex::encode(Sha256::digest(g.collections.join("\n")))
        )
    };
    grants.iter().map(one).collect::<Vec<_>>().join(",")
}

impl Store {
    /// Let `signer` write only documents in `collections` from the next record on. The owner
    /// can't be limited, and a later grant replaces an earlier one.
    pub fn grant(&mut self, signer: &[u8; 32], collections: &[&str]) -> Result<(), VathiDbError> {
        if !self.is_trusted(signer) {
            return Err(VathiDbError::UntrustedSigner(hex::encode(signer)));
        }
        if self.owner_identity().public_key() == *signer || collections.is_empty() {
            return Err(VathiDbError::NotPermitted(hex::encode(signer)));
        }
        for c in collections {
            validate_name(c)?;
        }
        let grant = Grant {
            ed25519: *signer,
            collections: collections.iter().map(|c| c.to_string()).collect(),
            since: self.records.len() as u64,
        };
        let (saved, disk) = (self.grants.len(), self.disk);
        self.grants.push(grant.clone());
        self.write_change(vec![grant.entry()]).inspect_err(|_| {
            if self.disk == disk {
                self.grants.truncate(saved);
            }
        })
    }

    /// The collections `signer` may write at record `id`, or `None` if it is not limited.
    pub fn allowed_collections(&self, signer: &[u8; 32], id: u64) -> Option<&[String]> {
        let g = self
            .grants
            .iter()
            .rev()
            .find(|g| &g.ed25519 == signer && g.since <= id)?;
        Some(&g.collections)
    }

    /// Refuse a record by `author` at `id` that is not a document in a collection it may write.
    pub(super) fn check_grant(
        &self,
        author: &[u8; 32],
        id: u64,
        collection: Option<&str>,
    ) -> Result<(), VathiDbError> {
        match self.allowed_collections(author, id) {
            Some(allowed) if !collection.is_some_and(|c| allowed.iter().any(|a| a == c)) => {
                Err(VathiDbError::NotPermitted(hex::encode(author)))
            }
            _ => Ok(()),
        }
    }

    /// Check every record from `from` on against the grants; the plaintext tells a document's
    /// collection.
    pub(super) fn check_grants_from(&self, from: usize) -> Result<(), VathiDbError> {
        if self.grants.is_empty() {
            return Ok(());
        }
        for id in from as u64..self.records.len() as u64 {
            let author = key32(&self.records[id as usize].author)?;
            if self.allowed_collections(&author, id).is_none() {
                continue;
            }
            let plain = self.get(id)?;
            let op = crate::docs::op::DocOp::decode(&plain);
            self.check_grant(&author, id, op.as_ref().map(|o| o.collection))?;
        }
        Ok(())
    }
}

/// The grants as log entries, for a rewritten file.
pub(super) fn entries(grants: &[Grant]) -> impl Iterator<Item = Entry> + '_ {
    grants.iter().map(Grant::entry)
}
