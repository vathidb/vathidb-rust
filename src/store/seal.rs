//! Seals: one post-quantum signature per author over a whole batch, in place of one per record.
//! Each record keeps its own Ed25519 signature; the seal signs the hash of the batch's last
//! record, which chains to every record before it, so changing any of them breaks the seal.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::signers::{SignerKey, key_for};
use crate::chain::Record;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::signing::{Identity, pq, slh};
use crate::{Labels, VathiDbError};

/// One author's post-quantum signatures over a batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    /// Hex Ed25519 key of the author whose records it covers.
    pub author: String,
    /// The author's first record in the batch.
    pub first: u64,
    /// The batch's last record.
    pub last: u64,
    /// Hex hash of record `last`.
    pub head: String,
    /// Hex ML-DSA-65 signature.
    pub pq_signature: String,
    /// Hex SLH-DSA signature, for authors with an SLH-DSA key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slh_signature: Option<String>,
}

impl Seal {
    /// Seal `author`'s records from `first` through `last` with the keys it has.
    pub fn new(
        author: &Identity,
        labels: Labels,
        db: &[u8],
        first: u64,
        last: &Record,
        with_slh: bool,
    ) -> Self {
        let mut seal = Seal {
            author: hex::encode(author.public_key()),
            first,
            last: last.id,
            head: hex::encode(last.hash()),
            pq_signature: String::new(),
            slh_signature: None,
        };
        let (msg, ctx) = (seal.message(labels, db), context(labels));
        seal.pq_signature = hex::encode(author.sign_pq(&msg, &ctx));
        if with_slh {
            seal.slh_signature = Some(hex::encode(author.sign_slh(&msg, &ctx)));
        }
        seal
    }

    fn message(&self, labels: Labels, db: &[u8]) -> Vec<u8> {
        let (a, f, l, h) = (&self.author, self.first, self.last, &self.head);
        let db = hex::encode(db);
        format!(
            "{} seal v1|db={db}|author={a}|first={f}|last={l}|head={h}",
            labels.name()
        )
        .into_bytes()
    }

    /// Check the seal against the records and the keys its author had at `first`.
    fn check(
        &self,
        records: &[Arc<Record>],
        labels: Labels,
        db: &[u8],
        keys: (&[SignerKey], &[SignerKey]),
    ) -> Result<(), VathiDbError> {
        let broken = VathiDbError::BrokenChain(self.last);
        let last = records.get(self.last as usize).ok_or(broken)?;
        if self.first > self.last || self.head != hex::encode(last.hash()) {
            return Err(VathiDbError::BrokenChain(self.last));
        }
        let bad = || VathiDbError::BadSignature(self.last);
        let author = decode_hex::<32>(&self.author).ok_or_else(bad)?;
        let (msg, ctx) = (self.message(labels, db), context(labels));
        let valid = |sig: &str, key: &SignerKey, verify: Verify| {
            decode_hex_vec(sig).is_some_and(|sig| verify(&key.key, &msg, &sig, &ctx))
        };
        let pq_key = key_for(keys.0, &author, self.first).ok_or_else(bad)?;
        let slh_ok = match (key_for(keys.1, &author, self.first), &self.slh_signature) {
            (None, None) => true,
            (Some(key), Some(sig)) => valid(sig, key, slh::verify),
            _ => false,
        };
        (valid(&self.pq_signature, pq_key, pq::verify) && slh_ok)
            .then_some(())
            .ok_or_else(bad)
    }
}

/// A post-quantum signature check: key, message, signature, context.
type Verify = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

fn context(labels: Labels) -> Vec<u8> {
    format!("{} seal v1", labels.name()).into_bytes()
}

/// The seals covering records from `from` up to `to`, each checked; any bad one is an error.
pub fn check<'a>(
    seals: &'a [Seal],
    records: &[Arc<Record>],
    (from, to): (usize, usize),
    labels: Labels,
    db: &[u8],
    keys: (&[SignerKey], &[SignerKey]),
) -> Result<Vec<&'a Seal>, VathiDbError> {
    let needed: Vec<&Seal> = seals
        .iter()
        .filter(|s| s.last as usize >= from && (s.first as usize) < to)
        .collect();
    needed
        .iter()
        .try_for_each(|s| s.check(records, labels, db, keys))?;
    Ok(needed)
}

/// A seal read from the log names records already in it, comes in order of `last`, and is
/// the only one by its author with that `last`: a copied seal can't be added to a file.
pub fn in_place(s: &Seal, seals: &[Seal], records: usize) -> bool {
    s.first <= s.last
        && (s.last as usize) < records
        && seals.last().is_none_or(|p| p.last <= s.last)
        && !seals
            .iter()
            .any(|o| o.author == s.author && o.last == s.last)
}

/// True if a checked seal by `r`'s author covers it and was made with the keys `r` owed.
pub fn covers(valid: &[&Seal], r: &Record, keys: (&[SignerKey], &[SignerKey])) -> bool {
    let Some(author) = decode_hex::<32>(&r.author) else {
        return false;
    };
    let same = |ks: &[SignerKey], at: u64| {
        key_for(ks, &author, at).map(|k| &k.key) == key_for(ks, &author, r.id).map(|k| &k.key)
    };
    // Seals are written in order, and batches don't overlap.
    let start = valid.partition_point(|s| s.last < r.id);
    let Some(end) = valid.get(start).map(|s| s.last) else {
        return false;
    };
    valid[start..]
        .iter()
        .take_while(|s| s.last == end)
        .any(|s| {
            s.author == r.author
                && (s.first..=s.last).contains(&r.id)
                && same(keys.0, s.first)
                && same(keys.1, s.first)
        })
}

#[cfg(test)]
#[path = "seal_tests.rs"]
mod tests;
