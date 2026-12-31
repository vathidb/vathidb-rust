//! The witness's anchors, one file per database, and the rules for replacing them.

use std::path::{Path, PathBuf};

use super::Cosignature;
pub(super) use super::seen::{Seen, seen};

use crate::VathiDbError;
use crate::merkle::{ConsistencyProof, verify_consistency};
use crate::signing::{Identity, PublicSigner};
use crate::store::{Anchor, FileAnchor};

/// The anchors a witness keeps, and the key it cosigns them with.
pub struct Book {
    files: FileAnchor,
    identity: Identity,
    dir: PathBuf,
    /// Keep anchors only for databases the operator enrolled.
    enrolled_only: bool,
}

/// What `Book::save` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    /// The anchor is stored, with the witness's cosignature if it carries a Merkle root.
    Done(Option<Cosignature>),
    /// Send it again with a consistency proof from this many records.
    NeedProof(u64),
}

/// Longest anchor kept, so a signed answer carrying it always fits in one line.
const MAX_ANCHOR: usize = 4096;

impl Book {
    /// Keep anchors in `dir`, with the signing key saved there (made on first use).
    pub fn new(dir: impl AsRef<Path>) -> Result<Self, VathiDbError> {
        let dir = dir.as_ref();
        Ok(Book {
            files: FileAnchor::new(dir),
            identity: Identity::from_bytes(&*super::seed::seed(dir)?),
            dir: dir.to_path_buf(),
            enrolled_only: false,
        })
    }

    /// Refuse every database the operator did not enrol with `enrol`.
    pub fn enrolled_only(mut self, on: bool) -> Self {
        self.enrolled_only = on;
        self
    }

    /// The signed answer to a `LOAD` carrying `nonce`.
    pub(super) fn signed_load(
        &self,
        salt: &[u8],
        nonce: &[u8; 32],
    ) -> Result<String, VathiDbError> {
        let found = self.load(salt)?;
        let answer = found.as_deref().unwrap_or(super::reply::NONE);
        let proof = super::reply::LoadProof::sign(&self.identity, salt, nonce, answer);
        Ok(match found {
            Some(a) => format!("FOUND {a} {proof}"),
            None => format!("NONE {proof}"),
        })
    }

    /// Answer a client's `PQ` line: the line to send back, and this connection's keys.
    pub(super) fn accept_pq(
        &self,
        hello: &str,
    ) -> Result<(String, super::channel::Channel), VathiDbError> {
        super::channel::Channel::accept(&self.identity, hello)
    }

    /// The public keys clients check cosignatures and load answers with.
    pub fn key(&self) -> PublicSigner {
        self.identity.public()
    }

    /// The anchor saved for this database, if any.
    /// A stranger's anchor from before the enrolment counts as none: the owner then saves anew.
    pub fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        let enrolled = super::enrol::enrolled(&self.dir, salt)?;
        Ok(self
            .files
            .load(salt)?
            .filter(|a| match (&enrolled, seen(salt, a)) {
                (None, _) => true,
                (Some(e), Ok(s)) => s.owner.as_ref() == Some(e) || s.earlier.contains(e),
                (Some(_), Err(_)) => false,
            }))
    }

    /// Save `data` unless it has fewer records or signer keys than the saved anchor, or the
    /// same number of records with a different last record (a forked history). Once an anchor
    /// carries a Merkle root, a newer one must too, with `proof` that it only extends it.
    pub fn save(
        &self,
        salt: &[u8],
        data: &str,
        proof: Option<Vec<[u8; 32]>>,
    ) -> Result<Saved, VathiDbError> {
        let refuse = |why: &str| Err(VathiDbError::Witness(why.into()));
        // Only the text a store writes is kept, so the owner can always read it back.
        if data.len() > MAX_ANCHOR || !crate::store::anchor_is_canonical(data) {
            return refuse("not an anchor as a store writes it");
        }
        let new = seen(salt, data)?;
        if new.bad_owner {
            return refuse("the owner's signature on the anchor does not verify");
        }
        // Stores sign every anchor, so an unsigned one can only be someone claiming the salt first.
        if new.owner.is_none() {
            return refuse("the anchor carries no owner signature");
        }
        // An enrolled owner, or its successor after key rotations, is the only one let in.
        let enrolled = super::enrol::enrolled(&self.dir, salt)?;
        let of_owner = |s: &Seen| {
            enrolled
                .as_ref()
                .is_none_or(|e| s.owner.as_ref() == Some(e) || s.earlier.contains(e))
        };
        if !of_owner(&new) {
            return refuse("anchor not signed by the owner enrolled for this database");
        }
        if enrolled.is_none() && self.enrolled_only {
            return refuse("this witness keeps anchors only for enrolled databases");
        }
        if let Some(old) = self.load(salt)? {
            let old = seen(salt, &old)?;
            // Once an owner has signed an anchor, only that owner can move it.
            let handed_over = old.owner.as_ref().is_some_and(|o| new.earlier.contains(o));
            if old.owner.is_some() && new.owner != old.owner && !handed_over {
                return refuse("anchor not signed by this database's owner");
            }
            if let Some(need) = extends(&old, &new, proof)? {
                return Ok(Saved::NeedProof(need));
            }
            if new.count < old.count {
                return refuse(&format!(
                    "anchor has {} records, not {}",
                    old.count, new.count
                ));
            }
            if new.count == old.count && new.head != old.head {
                return refuse(&format!(
                    "record {} differs from the anchored one",
                    new.count
                ));
            }
            if new.keys.iter().zip(&old.keys).any(|(n, o)| n < o) {
                return refuse("fewer signer keys, retirements, grants or councils than anchored");
            }
            if new.keys.len() < old.keys.len() {
                return refuse("the anchor no longer covers retirements, grants or councils");
            }
        }
        self.files.save(salt, data)?;
        let cosign = new
            .root
            .map(|r| Cosignature::sign(&self.identity, salt, new.count, &r));
        Ok(Saved::Done(cosign))
    }
}

/// `Some(count)` if a proof from `count` records is needed; an error if `new` is not an
/// extension of `old`.
fn extends(
    old: &Seen,
    new: &Seen,
    proof: Option<Vec<[u8; 32]>>,
) -> Result<Option<u64>, VathiDbError> {
    let Some(old_root) = old.root else {
        return Ok(None); // Anchored before roots: only the count and head rules apply.
    };
    let refuse = |why: &str| Err(VathiDbError::Witness(why.into()));
    let Some(new_root) = new.root else {
        return refuse("anchor has no Merkle root, but the anchored one has");
    };
    if new.count <= old.count {
        // Fewer records is refused by the count rule; the same count must keep the same root.
        return match new.count == old.count && new_root != old_root {
            true => refuse("Merkle root differs from the anchored one"),
            false => Ok(None),
        };
    }
    let Some(path) = proof else {
        return Ok(Some(old.count));
    };
    let proof = ConsistencyProof {
        old_size: old.count,
        new_size: new.count,
        path,
    };
    match verify_consistency(&proof, (old.count, &old_root), (new.count, &new_root)) {
        true => Ok(None),
        false => refuse("history does not extend the anchored one"),
    }
}

#[cfg(test)]
mod tests;
