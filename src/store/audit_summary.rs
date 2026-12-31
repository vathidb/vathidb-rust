//! The keyless audit's summary of a file, and the audit of version 1 and 2 JSON files.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::audit::{Audit, Signer};
use super::file;
use super::signers::{self, SignerKey, key32};
use super::slots::KeySlot;
use super::verify::{self, Trust};
use crate::chain::Record;
use crate::crypto::SALT_LEN;
use crate::encoding::decode_hex;
use crate::merkle;
use crate::signing::Level;
use crate::{Labels, VathiDbError};

/// Version 1 or 2 JSON file: legacy names, no key slots and no post-quantum keys.
pub(super) fn audit_legacy(bytes: &[u8]) -> Result<Audit, VathiDbError> {
    let f = file::parse(bytes)?;
    let salt = decode_hex::<SALT_LEN>(&f.salt).ok_or(VathiDbError::Authentication)?;
    let trusted = f
        .trusted_signers
        .iter()
        .map(|s| key32(s))
        .collect::<Result<Vec<_>, _>>()?;
    let trust = Trust {
        trusted: &trusted,
        ..Trust::default()
    };
    let kdf = file::kdf_of(&f);
    let records: Vec<_> = f.records.into_iter().map(Arc::new).collect();
    verify::verify_chain(&records, Labels::Legacy, &salt, trust)?;
    let mut audit = summary(&records, &trusted, &[], &[], Vec::new());
    audit.committed_len = bytes.len() as u64;
    audit.kdf = Some(kdf);
    Ok(audit)
}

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
