//! Merkle roots and proofs over the records: show one record is in the database, or that a
//! newer state only added records to an older one, with O(log n) hashes.

use std::sync::Arc;

use super::Store;
use crate::VathiDbError;
use crate::chain::Record;
use crate::merkle::{self, ConsistencyProof, Frontier, InclusionProof};
use crate::witness::note;

impl Store {
    /// The Merkle root over every record, as the next commit will store it.
    pub fn merkle_root(&self) -> [u8; 32] {
        let mut f = if self.frontier_fits() {
            self.frontier.clone()
        } else {
            Frontier::default()
        };
        extend(&mut f, &self.records);
        f.root()
    }

    /// The current state as a standard signed checkpoint (C2SP tlog-checkpoint): origin,
    /// record count and Merkle root, signed by the owner's Ed25519 key under the origin's name.
    /// Witnesses' `Cosignature::note_line`s can be appended to it. Record signatures start
    /// with `<name> record`, never with the origin's `vathidb/`, so neither can pass as the other.
    pub fn signed_checkpoint(&self) -> String {
        let origin = note::origin(&self.salt);
        let text = note::checkpoint(&origin, self.records.len() as u64, &self.merkle_root());
        let owner = self.owner_identity();
        let sig = owner.sign(text.as_bytes());
        let line = note::line(&origin, note::ED25519, &owner.public_key(), &sig);
        format!("{text}\n{line}")
    }

    /// The database's salt, which also identifies it to witnesses and in checkpoints.
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// The verifier key standard tools check this database's checkpoints with.
    pub fn checkpoint_vkey(&self) -> String {
        let key = self.owner_identity().public_key();
        note::vkey(&note::origin(&self.salt), note::ED25519, &key)
    }

    /// Proof that record `id` is in the database whose Merkle root is `merkle_root()`.
    pub fn prove_record(&self, id: u64) -> Result<InclusionProof, VathiDbError> {
        let sub = |a, b| self.subtree(a, b);
        // On a 32-bit machine a large id must not wrap round to another record.
        let at = usize::try_from(id).map_err(|_| VathiDbError::NotFound(id))?;
        merkle::prove_inclusion_by(self.records.len(), at, &sub).ok_or(VathiDbError::NotFound(id))
    }

    /// Proof that the current records begin with the first `old_count`, unchanged.
    pub fn prove_append_only(&self, old_count: u64) -> Result<ConsistencyProof, VathiDbError> {
        let sub = |a, b| self.subtree(a, b);
        let held = self.records.len();
        let too_many = || super::snapshot::more_than_held(old_count, held);
        let old = usize::try_from(old_count).map_err(|_| too_many())?;
        merkle::prove_consistency_by(held, old, &sub).ok_or_else(too_many)
    }

    /// The hash of record `id`, which an inclusion proof is checked against.
    pub fn record_hash(&self, id: u64) -> Result<[u8; 32], VathiDbError> {
        let r = usize::try_from(id).ok().and_then(|i| self.records.get(i));
        r.map(|r| r.hash()).ok_or(VathiDbError::NotFound(id))
    }

    /// Bring the frontier up to every record, starting over if records were dropped or replaced.
    pub(super) fn catch_up_frontier(&mut self) -> &Frontier {
        if !self.frontier_fits() {
            self.frontier = Frontier::default();
        }
        extend(&mut self.frontier, &self.records);
        &self.frontier
    }

    /// True if the frontier covers a prefix of the current records; the hash chain makes the
    /// last covered record's hash stand for every record before it.
    fn frontier_fits(&self) -> bool {
        let n = self.frontier.count() as usize;
        n == 0 || self.records.get(n - 1).map(|r| r.hash()) == self.frontier.last()
    }

    pub(super) fn leaves(&self) -> Vec<[u8; 32]> {
        self.records
            .iter()
            .map(|r| merkle::leaf(&r.hash()))
            .collect()
    }
}

fn extend(f: &mut Frontier, records: &[Arc<Record>]) {
    for r in records.iter().skip(f.count() as usize) {
        f.push(&r.hash());
    }
}
