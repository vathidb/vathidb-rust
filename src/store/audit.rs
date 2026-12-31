//! Checking a database file without its password: hash chain, signatures and signers.

use std::path::Path;
use std::sync::Arc;

use super::audit_summary::summary;
use super::council::View;
use super::council_check;
use super::entry::Entry;
use super::key_raise::{KeyRaise, push_pq};
use super::replay;
use super::signers::{self, SignerKey, key32, retired_key, signer_key};
use super::slots::KeySlot;
use super::verify::Trust;
use super::{log, retire, verify};
use crate::chain::Record;
use crate::crypto::SALT_LEN;
use crate::encoding::decode_hex;
use crate::merkle;
use crate::signing::Level;
use crate::{Labels, VathiDbError};

/// What a keyless check of a database file found.
pub struct Audit {
    /// Hash of every committed record, in order.
    pub hashes: Vec<[u8; 32]>,
    /// Trusted signers listed in the file, in the order they were added.
    pub signers: Vec<Signer>,
    /// Key slots: how the database unlocks; their secrets stay encrypted.
    pub slots: Vec<KeySlot>,
    /// File length up to the end of its last commit; shorter than the file if a write was cut.
    pub committed_len: u64,
    /// Merkle root over the committed records; the last commit's stored root, if any, matches.
    pub root: [u8; 32],
    /// Key rotations committed; the list only grows.
    pub rotations: usize,
    /// Signer retirements committed; the list only grows.
    pub retirements: usize,
    /// Grants committed; the list only grows.
    pub grants: usize,
    /// The file's own Argon2id settings if it has no key slots; open and the audit refuse such a file.
    pub kdf: Option<crate::crypto::KdfParams>,
}

/// A trusted signer as a keyless check sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Signer {
    /// Ed25519 public key.
    pub key: [u8; 32],
    /// SHA-256 of its newest ML-DSA public key, if it has one.
    pub pq: Option<[u8; 32]>,
    /// The level of its newest ML-DSA key, which names the algorithms it signs with now.
    pub level: Option<Level>,
    /// SHA-256 of its SLH-DSA public key, if it has one.
    pub slh: Option<[u8; 32]>,
    /// Committed records it signed.
    pub records: usize,
    /// True once it was retired: it can no longer sign.
    #[serde(default)]
    pub retired: bool,
    /// The record count at its earliest retirement: it signs nothing from there on.
    #[serde(default)]
    pub retired_until: Option<u64>,
}

/// Verify every committed record's chain link and signatures against the signers listed in
/// the file. Without the password the header tag can't be checked, so a writer with access to
/// the file could add a signer; `Verifier` watches for that between checks.
pub fn audit_file(path: &Path) -> Result<Audit, VathiDbError> {
    // Only a regular file is read, so a pipe put at the path can't hang the caller.
    if !std::fs::metadata(path)?.is_file() {
        let why = format!("{} is not a regular file", path.display());
        return Err(VathiDbError::Io(std::io::Error::other(why)));
    }
    audit_bytes(&super::storage::read_regular(path)?)
}

/// The database's salt: random, public, and the same for its whole life. It names the database
/// to a key service (see `KeyFile::from_service`).
pub fn database_salt(path: &Path) -> Result<[u8; SALT_LEN], VathiDbError> {
    let bytes = super::storage::read_regular(path)?;
    let salt = if log::has_magic(&bytes) {
        let first = log::parse(&bytes)?.into_iter().next();
        match Entry::decode(first.ok_or(VathiDbError::Corrupt(0))?.payload)? {
            Entry::Init { salt, .. } => salt,
            _ => return Err(VathiDbError::Corrupt(0)),
        }
    } else {
        return Err(VathiDbError::UnsupportedFormat(0));
    };
    decode_hex(&salt).ok_or(VathiDbError::Corrupt(0))
}

/// `audit_file`, for a database file already read into memory.
pub fn audit_bytes(bytes: &[u8]) -> Result<Audit, VathiDbError> {
    if !log::has_magic(bytes) {
        return Err(VathiDbError::UnsupportedFormat(0));
    }
    let frames = log::parse(bytes)?;
    let (first, rest) = frames.split_first().ok_or(VathiDbError::Corrupt(0))?;
    let Entry::Init {
        version,
        salt,
        labels,
        kdf,
    } = Entry::decode(first.payload)?
    else {
        return Err(VathiDbError::Corrupt(0));
    };
    replay::check_init(version, &kdf)?;
    replay::decode_as(first, version)?;
    let labels = Labels::from_tag(labels.as_deref())?;
    log::check_layout(bytes, version, labels)?;
    let salt = decode_hex::<SALT_LEN>(&salt).ok_or(VathiDbError::Corrupt(0))?;
    let (mut trusted, mut pq_keys, mut slh_keys) =
        (Vec::new(), Vec::<SignerKey>::new(), Vec::new());
    let (mut records, mut slots, mut retired) = (Vec::<Arc<Record>>::new(), Vec::new(), Vec::new());
    let (mut committed, mut committed_len, mut stored_root) = (None, 0, None);
    let (mut epochs, mut seals) = (Vec::new(), Vec::new());
    // Apply open's rules: entries allowed for this version, and every commit seals a change.
    let (mut changed, mut grants) = (false, Vec::new());
    let (mut councils, mut approvals) = (Vec::new(), Vec::new());
    // Every commit's root is checked, not only the last one's.
    let (mut frontier, mut leaves) = (merkle::Frontier::default(), 0);
    let mut proof = None;
    let decoded = rest
        .iter()
        .map(|f| replay::decode_as(f, version))
        .collect::<Result<Vec<_>, _>>()?;
    // Entries after the last commit were never committed: only their kind is checked, none is applied.
    if let Some((f, _)) = rest
        .iter()
        .zip(&decoded)
        .find(|(_, e)| !replay::allowed(e, version))
    {
        return Err(VathiDbError::Corrupt(f.end));
    }
    let committed_n = decoded
        .iter()
        .rposition(|e| matches!(e, Entry::Commit { .. }));
    let kept = committed_n.map_or(0, |i| i + 1);
    for (f, entry) in rest.iter().zip(decoded).take(kept) {
        let stray = proof.is_some() && !matches!(entry, Entry::PqSigner { .. });
        if stray || !replay::allowed(&entry, version) {
            return Err(VathiDbError::Corrupt(f.end));
        }
        let sealed = std::mem::replace(&mut changed, !matches!(entry, Entry::Commit { .. }));
        match entry {
            Entry::Signer { public_key } => trusted.push(key32(&public_key)?),
            Entry::KeyRaise { .. } => proof = Some(KeyRaise::from_entry(&entry)?),
            Entry::PqSigner {
                public_key,
                ml_dsa,
                since,
            } => {
                let key = signer_key(&public_key, &ml_dsa, since)?;
                push_pq(&mut pq_keys, key, proof.take().as_ref(), &salt)
                    .map_err(|_| VathiDbError::Authentication)?;
            }
            Entry::SlhSigner {
                public_key,
                slh,
                since,
            } => signers::push(
                &mut slh_keys,
                signer_key(&public_key, &slh, since)?,
                Level::of_slh_key,
            )
            .map_err(|_| VathiDbError::Authentication)?,
            Entry::SignerRetired { public_key, until } => {
                retired.push(retired_key(&public_key, until)?)
            }
            // Parsed as open parses it, so both refuse the same malformed grant.
            Entry::Grant {
                public_key,
                collections,
                since,
            } => grants.push(super::grants::Grant::parse(
                &public_key,
                &collections,
                since,
            )?),
            e @ (Entry::Council { .. } | Entry::Approval { .. }) => {
                council_check::read(e, &mut councils, &mut approvals)?
            }
            Entry::Record(r) => records.push(Arc::new(r)),
            Entry::Seal(s) => {
                if !super::seal::in_place(&s, &seals, records.len()) {
                    return Err(VathiDbError::Corrupt(f.end));
                }
                seals.push(s)
            }
            Entry::Commit { .. } if committed.is_some() && !sealed => {
                return Err(VathiDbError::Corrupt(f.end));
            }
            Entry::Commit { root, .. } => {
                // A commit's records need a signer trusted by the end of that commit, not a later one.
                let known = |r: &Arc<Record>| {
                    decode_hex::<32>(&r.author).is_some_and(|a| trusted.contains(&a))
                };
                if !records[leaves..].iter().all(known) {
                    return Err(VathiDbError::Corrupt(f.end));
                }
                records[leaves..]
                    .iter()
                    .for_each(|r| frontier.push(&r.hash()));
                leaves = records.len();
                if root
                    .as_ref()
                    .is_some_and(|r| *r != hex::encode(frontier.root()))
                {
                    return Err(VathiDbError::Corrupt(f.end));
                }
                if signers::starts_late(&pq_keys, &slh_keys, records.len()) {
                    return Err(VathiDbError::Corrupt(f.end));
                }
                committed_len = f.end;
                stored_root = root;
                committed = Some([
                    records.len(),
                    trusted.len(),
                    pq_keys.len(),
                    slh_keys.len(),
                    slots.len(),
                    retired.len(),
                    epochs.len(),
                    seals.len(),
                    grants.len(),
                    councils.len(),
                    approvals.len(),
                ])
            }
            Entry::KeySlot(slot) => slots.push(slot),
            Entry::KeyEpoch { since, .. } => epochs.push(since),
            Entry::Init { .. } => {}
        }
    }
    // Open refuses a log with no commit; entries after the last commit don't count yet.
    let committed = committed.ok_or(VathiDbError::Authentication)?;
    // Open checks every slot in the file, sealed or not.
    replay::check_slots(&slots.iter().collect::<Vec<_>>())?;
    records.truncate(committed[0]);
    trusted.truncate(committed[1]);
    pq_keys.truncate(committed[2]);
    slh_keys.truncate(committed[3]);
    slots.truncate(committed[4]);
    // A file with key slots can't be opened without one, so a backup with none is no backup.
    if slots.is_empty() {
        return Err(VathiDbError::Corrupt(committed_len));
    }
    retired.truncate(committed[5]);
    epochs.truncate(committed[6]);
    seals.truncate(committed[7]);
    grants.truncate(committed[8]);
    councils.truncate(committed[9]);
    approvals.truncate(committed[10]);
    let view = View {
        salt: &salt,
        trusted: &trusted,
        retired: &retired,
        grants: &grants,
        epochs: &epochs,
        councils: &councils,
        approvals: &approvals,
    };
    // Open refuses an admin change the council did not approve, so the audit does too.
    if council_check::missing(&view).is_some() {
        return Err(VathiDbError::Authentication);
    }
    let (rotations, retirements) = (epochs.len(), retired.len());
    replay::check_epochs(epochs.iter().copied(), records.len(), committed_len)?;
    let trust = Trust {
        trusted: &trusted,
        pq: &pq_keys,
        slh: &slh_keys,
        seals: &seals,
        require_pq: false,
    };
    verify::verify_chain(&records, labels, &salt, trust)?;
    retire::check(&records, 0, &retired)?;
    let mut audit = summary(&records, &trusted, &pq_keys, &slh_keys, slots);
    for s in &mut audit.signers {
        s.retired_until = signers::retired_at(&retired, &s.key);
        s.retired = s.retired_until.is_some();
    }
    audit.committed_len = committed_len;
    (audit.rotations, audit.retirements) = (rotations, retirements);
    audit.grants = grants.len();
    audit.kdf = audit.slots.is_empty().then_some(kdf);
    // The last commit's root must be the root of the records it commits.
    if stored_root.is_some_and(|r| r != hex::encode(audit.root)) {
        return Err(VathiDbError::Corrupt(committed_len));
    }
    Ok(audit)
}
