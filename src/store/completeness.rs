//! Completeness proofs: show that a query on an indexed field returned every matching document,
//! not only that the documents returned are real. The owner signs the field index's root next
//! to the record count and Merkle root, and a B+ tree range proof shows every entry in range.

use crate::VathiDbError;
use crate::btree::Proof;
use crate::docs::fields::{as_ref, bounds, path_of};
use crate::query::Filter;
use crate::signing::{self, PublicSigner, pq};

use super::Store;

/// Context of the index root's post-quantum signature.
const CONTEXT: &[u8] = b"vathidb index v1";

/// A field-index range proof with the owner's signatures over the index root.
#[derive(Debug, Clone)]
pub struct QueryProof {
    /// How many records the database held.
    pub count: u64,
    /// Their Merkle root.
    pub records: [u8; 32],
    /// The field index's root hash.
    pub index: [u8; 32],
    /// The range proof over the index.
    pub proof: Proof,
    /// The owner's Ed25519 signature.
    pub ed25519: [u8; 64],
    /// The owner's ML-DSA signature.
    pub ml_dsa: Vec<u8>,
}

/// What the signatures cover; each name's length comes first, so no two names read alike.
fn message(salt: &[u8], collection: &str, path: &str, p: &QueryProof) -> Vec<u8> {
    format!(
        "vathidb index v1|db={}|collection={}:{collection}|field={}:{path}|count={}|records={}|index={}",
        hex::encode(salt),
        collection.len(),
        path.len(),
        p.count,
        hex::encode(p.records),
        hex::encode(p.index)
    )
    .into_bytes()
}

impl QueryProof {
    /// Check the proof against the owner's keys and return the record id of every document
    /// whose `path` value falls in `filter`'s range, in value order. Fails if any is left out.
    /// Index keys hold numbers as 64-bit floats, so for any filter on a number of 2^53 or more,
    /// documents with a nearby value may be included too: compare the documents themselves.
    /// Fails if `filter` names another field than `path`. `at` is the record count and Merkle
    /// root the caller trusts now, such as from a signed checkpoint or a witness's cosignature:
    /// a proof made at another state is refused, so an old answer can't hide a newer match.
    pub fn verify(
        &self,
        owner: &PublicSigner,
        salt: &[u8],
        collection: &str,
        path: &str,
        filter: &Filter,
        at: (u64, [u8; 32]),
    ) -> Result<Vec<u64>, VathiDbError> {
        if (self.count, self.records) != at {
            return Err(VathiDbError::Authentication);
        }
        let msg = message(salt, collection, path, self);
        let signed = signing::verify(&owner.ed25519, &msg, &self.ed25519)
            && pq::verify(&owner.ml_dsa, &msg, &self.ml_dsa, CONTEXT);
        if path_of(filter) != Some(path) {
            return Err(VathiDbError::Authentication);
        }
        let (start, end) = bounds(filter).ok_or(VathiDbError::Authentication)?;
        if !signed {
            return Err(VathiDbError::Authentication);
        }
        let entries = self
            .proof
            .verify(&self.index, as_ref(&start), as_ref(&end))?;
        Ok(entries.into_iter().map(|(_, id)| id).collect())
    }
}

impl Store {
    /// A completeness proof for `filter` on `collection`'s index of `path`; `None` without such
    /// an index, for a filter an index can't serve, or for a filter on another field. The proof
    /// carries whole index leaves, so its reader also sees the field values and record ids of
    /// nearby documents that don't match: give it only to someone who may see that index.
    pub fn prove_query(&self, collection: &str, path: &str, filter: &Filter) -> Option<QueryProof> {
        if path_of(filter) != Some(path) {
            return None;
        }
        let (proof, index) = self.docs.prove_field(collection, path, filter)?;
        let owner = self.owner_identity();
        let mut p = QueryProof {
            count: self.records.len() as u64,
            records: self.merkle_root(),
            index,
            proof,
            ed25519: [0; 64],
            ml_dsa: Vec::new(),
        };
        let msg = message(&self.salt, collection, path, &p);
        p.ed25519 = owner.sign(&msg);
        p.ml_dsa = owner.sign_pq(&msg, CONTEXT);
        Some(p)
    }
}
