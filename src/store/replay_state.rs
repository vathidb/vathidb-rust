//! The state a log replay rebuilds, entry by entry, and cuts back to the last commit.

use std::sync::Arc;

use super::grants::Grant;
use super::seal::Seal;
use super::signers::{PqSigner, SignerKey};
use super::slots::KeySlot;
use crate::chain::Record;

/// State being rebuilt, entry by entry.
#[derive(Default)]
pub(super) struct State {
    pub trusted: Vec<[u8; 32]>,
    pub pq: Vec<PqSigner>,
    /// Proofs for raised keys; one whose key was cut back is never written again.
    pub raises: Vec<super::KeyRaise>,
    pub slh: Vec<SignerKey>,
    pub retired: Vec<SignerKey>,
    pub grants: Vec<Grant>,
    pub slots: Vec<KeySlot>,
    pub epochs: Vec<(u64, String)>,
    pub records: Vec<Arc<Record>>,
    pub seals: Vec<Seal>,
    pub councils: Vec<super::council::Council>,
    pub approvals: Vec<super::council::Approval>,
}

/// Indexes into `State::lens`.
pub(super) const SLOTS: usize = 5;
pub(super) const RECORDS: usize = 7;

impl State {
    /// How many of each part the state holds, to cut it back to a commit.
    pub fn lens(&self) -> [usize; 11] {
        [
            self.trusted.len(),
            self.pq.len(),
            self.slh.len(),
            self.retired.len(),
            self.grants.len(),
            self.slots.len(),
            self.epochs.len(),
            self.records.len(),
            self.seals.len(),
            self.councils.len(),
            self.approvals.len(),
        ]
    }

    /// Drop everything after the lengths `l` from `lens`.
    pub fn truncate(&mut self, l: [usize; 11]) {
        self.trusted.truncate(l[0]);
        self.pq.truncate(l[1]);
        self.slh.truncate(l[2]);
        self.retired.truncate(l[3]);
        self.grants.truncate(l[4]);
        self.slots.truncate(l[SLOTS]);
        self.epochs.truncate(l[6]);
        self.records.truncate(l[RECORDS]);
        self.seals.truncate(l[8]);
        self.councils.truncate(l[9]);
        self.approvals.truncate(l[10]);
    }

    pub fn header<'a>(
        &'a self,
        version: u32,
        kdf: &'a crate::crypto::KdfParams,
        salt: &'a [u8],
        labels: crate::Labels,
    ) -> super::header::Header<'a> {
        super::header::Header {
            labels,
            version,
            kdf,
            salt,
            trusted: &self.trusted,
            pq: &self.pq,
            slh: &self.slh,
            retired: &self.retired,
            grants: &self.grants,
            councils: &self.councils,
            approvals: &self.approvals,
            slots: &self.slots,
            epochs: super::epochs::label(self.epochs.iter().map(|(s, p)| (*s, p.as_str()))),
            count: self.records.len(),
            head: self
                .records
                .last()
                .map(|r| r.hash())
                .unwrap_or(crate::chain::GENESIS),
            root: None,
        }
    }
}
