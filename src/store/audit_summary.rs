//! The keyless audit's summary of a file.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::audit::{Audit, Signer};
use super::signers::{self, SignerKey};
use super::slots::KeySlot;
use crate::chain::Record;
use crate::merkle;
use crate::signing::Level;

pub(super) fn summary(
    records: &[Arc<Record>],
    trusted: &[[u8; 32]],
    pq_keys: &[SignerKey],
    slh_keys: &[SignerKey],
    slots: Vec<KeySlot>,
) -> Audit {
    // One pass over the records, not one per signer.
    let mut per_author: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for r in records {
        *per_author.entry(r.author.as_str()).or_default() += 1;
    }
    let signers = trusted
        .iter()
        .map(|key| Signer {
            key: *key,
            pq: fingerprint(pq_keys, key),
            level: signers::newest(pq_keys, key).and_then(|k| Level::of_ml_dsa_key(&k.key)),
            slh: fingerprint(slh_keys, key),
            records: per_author
                .get(hex::encode(key).as_str())
                .copied()
                .unwrap_or(0),
            retired: false,
            retired_until: None,
        })
        .collect();
    Audit {
        hashes: records.iter().map(|r| r.hash()).collect(),
        signers,
        slots,
        committed_len: 0,
        rotations: 0,
        retirements: 0,
        grants: 0,
        kdf: None,
        root: merkle::root(
            &records
                .iter()
                .map(|r| merkle::leaf(&r.hash()))
                .collect::<Vec<_>>(),
        ),
    }
}

fn fingerprint(keys: &[SignerKey], signer: &[u8; 32]) -> Option<[u8; 32]> {
    let k = signers::newest(keys, signer)?;
    Some(Sha256::digest(&k.key).into())
}
