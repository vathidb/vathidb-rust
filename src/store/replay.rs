//! Rebuild a store's state from its log, checking the HMAC tag at every commit.

use std::sync::Arc;

use super::FORMAT_VERSION;
use super::council_check;
use super::entry::Entry;
use super::grants::Grant;
use super::key_raise::{KeyRaise, push_pq};
use super::log::Frame;
use super::replay_state::{RECORDS, SLOTS, State};
use super::seal::Seal;
use super::signers::{self, PqSigner, SignerKey, key32, retired_key, signer_key};
use super::slots::{self, KeySlot, Secret};
use crate::chain::Record;
use crate::crypto::{KdfParams, Keys, SALT_LEN};
use crate::encoding::decode_hex;
use crate::signing::Level;
use crate::{Labels, VathiDbError};

/// The first log version (append-only log without post-quantum keys).
const FIRST_LOG_VERSION: u32 = 3;
/// The first version with key slots: the root secret is random, not derived from the password.
pub(super) const FIRST_SLOTS_VERSION: u32 = 5;
/// First version with SLH-DSA signer keys.
const FIRST_SLH_VERSION: u32 = 7;
/// Key epochs and retired signers come with version 7 files; older versions never had them.
const FIRST_EPOCH_VERSION: u32 = 7;
/// First version whose entries are binary instead of JSON.
const FIRST_BINARY_VERSION: u32 = 8;
/// Grants came with binary entries.
const FIRST_GRANT_VERSION: u32 = 8;

/// The committed state found in a log.
pub struct Replayed {
    pub version: u32,
    pub salt: [u8; SALT_LEN],
    pub kdf: KdfParams,
    pub keys: Keys,
    pub trusted: Vec<[u8; 32]>,
    pub pq: Vec<PqSigner>,
    pub raises: Vec<super::KeyRaise>,
    pub slh: Vec<SignerKey>,
    pub retired: Vec<SignerKey>,
    pub grants: Vec<Grant>,
    pub slots: Vec<KeySlot>,
    /// Start and sealed previous root of each key epoch, oldest first.
    pub epochs: Vec<(u64, String)>,
    pub records: Vec<Arc<Record>>,
    pub seals: Vec<Seal>,
    pub councils: Vec<super::council::Council>,
    pub approvals: Vec<super::council::Approval>,
    /// File offset just after the last commit; anything later was never committed.
    pub committed: u64,
}

/// Replay every frame; state after the last valid commit is kept, an unfinished tail is dropped.
pub fn replay(frames: &[Frame<'_>], secret: &Secret<'_>) -> Result<Replayed, VathiDbError> {
    let (first, rest) = frames.split_first().ok_or(VathiDbError::Corrupt(0))?;
    let Entry::Init {
        version,
        salt,
        kdf,
        labels,
    } = Entry::decode(first.payload)?
    else {
        return Err(VathiDbError::Corrupt(0));
    };
    // A changed name gives different keys, so every commit tag would fail.
    let labels = Labels::from_tag(labels.as_deref())?;
    // Before key slots a file always used the old name, so any other is a change to it.
    if version < FIRST_SLOTS_VERSION && labels != Labels::Legacy {
        return Err(VathiDbError::Corrupt(0));
    }
    check_init(version, &kdf)?;
    decode_as(first, version)?;
    let salt = decode_hex::<SALT_LEN>(&salt).ok_or(VathiDbError::Authentication)?;
    let mut entries = rest
        .iter()
        .map(|f| Ok((slim(decode_as(f, version)?, f), f.end)))
        .collect::<Result<Vec<_>, VathiDbError>>()?;
    // Entries after the last commit were never committed: only their kind is checked, none is applied.
    if let Some((_, end)) = entries.iter().find(|(e, _)| !allowed(e, version)) {
        return Err(VathiDbError::Corrupt(*end));
    }
    let committed = entries
        .iter()
        .rposition(|(e, _)| matches!(e, Entry::Commit { .. }));
    entries.truncate(committed.map_or(0, |i| i + 1));
    let (keys, used_slot) = keys_for(version, &salt, &kdf, labels, &entries, secret)?;
    let mut state = State::default();
    let mut last_commit = None;
    // A commit must seal at least one change; a repeated commit is a spliced log.
    let mut changed = false;
    // A stronger key's proof comes in the entry just before it.
    let mut proof = None;
    for (entry, end) in entries {
        if proof.is_some() && !matches!(entry, Entry::PqSigner { .. }) {
            return Err(VathiDbError::Corrupt(end));
        }
        if !allowed(&entry, version) {
            return Err(VathiDbError::Corrupt(end));
        }
        let sealed = std::mem::replace(&mut changed, !matches!(entry, Entry::Commit { .. }));
        match entry {
            Entry::KeySlot(slot) => state.slots.push(slot),
            Entry::KeyEpoch { since, previous } => state.epochs.push((since, previous)),
            Entry::Signer { public_key } => state.trusted.push(key32(&public_key)?),
            Entry::KeyRaise { .. } => proof = Some(KeyRaise::from_entry(&entry)?),
            Entry::PqSigner {
                public_key,
                ml_dsa,
                since,
            } => {
                let key = signer_key(&public_key, &ml_dsa, since)?;
                push_pq(&mut state.pq, key, proof.as_ref(), &salt)
                    .map_err(|_| VathiDbError::Authentication)?;
                state.raises.extend(proof.take());
            }
            Entry::SlhSigner {
                public_key,
                slh,
                since,
            } => signers::push(
                &mut state.slh,
                signer_key(&public_key, &slh, since)?,
                Level::of_slh_key,
            )
            .map_err(|_| VathiDbError::Authentication)?,
            Entry::SignerRetired { public_key, until } => {
                state.retired.push(retired_key(&public_key, until)?)
            }
            Entry::Grant {
                public_key,
                collections,
                since,
            } => state
                .grants
                .push(Grant::parse(&public_key, &collections, since)?),
            e @ (Entry::Council { .. } | Entry::Approval { .. }) => {
                council_check::read(e, &mut state.councils, &mut state.approvals)?
            }
            Entry::Record(r) => state.records.push(Arc::new(r)),
            Entry::Seal(s) => {
                if !super::seal::in_place(&s, &state.seals, state.records.len()) {
                    return Err(VathiDbError::Corrupt(end));
                }
                state.seals.push(s)
            }
            Entry::Commit { tag, root } => {
                let mut h = state.header(version, &kdf, &salt, keys.labels);
                h.root = root.as_deref().map(key32).transpose()?;
                h.check(&keys.mac, &tag)?;
                if last_commit.is_some() && !sealed {
                    return Err(VathiDbError::Corrupt(end));
                }
                last_commit = Some((state.lens(), end));
            }
            Entry::Init { .. } => return Err(VathiDbError::Corrupt(end)),
        }
    }
    let (lens, committed) = last_commit.ok_or(VathiDbError::Authentication)?;
    // A slot after the last commit was never sealed by the owner and must not unlock.
    if used_slot.is_some_and(|i| i >= lens[SLOTS]) {
        return Err(VathiDbError::Authentication);
    }
    state.truncate(lens);
    check_epochs(state.epochs.iter().map(|e| e.0), lens[RECORDS], committed)?;
    Ok(Replayed {
        version,
        salt,
        kdf,
        keys,
        trusted: state.trusted,
        pq: state.pq,
        raises: state.raises,
        slh: state.slh,
        retired: state.retired,
        grants: state.grants,
        slots: state.slots,
        epochs: state.epochs,
        records: state.records,
        seals: state.seals,
        councils: state.councils,
        approvals: state.approvals,
        committed,
    })
}

/// Refuse a log version open can't read and unsafe Argon2id settings.
pub(super) fn check_init(version: u32, kdf: &KdfParams) -> Result<(), VathiDbError> {
    if !(FIRST_LOG_VERSION..=FORMAT_VERSION).contains(&version) {
        return Err(VathiDbError::UnsupportedFormat(version));
    }
    kdf.validate()
}

/// Refuse more slots than the limit and any slot with badly formed fields.
pub(super) fn check_slots(slots: &[&KeySlot]) -> Result<(), VathiDbError> {
    if slots.len() > slots::MAX_SLOTS {
        return Err(VathiDbError::Corrupt(0));
    }
    slots.iter().try_for_each(|s| s.check())
}

/// Epochs start in order, at records that exist.
pub(super) fn check_epochs(
    starts: impl Iterator<Item = u64>,
    count: usize,
    committed: u64,
) -> Result<(), VathiDbError> {
    let starts: Vec<u64> = starts.collect();
    if starts.windows(2).any(|w| w[0] > w[1]) || starts.last().is_some_and(|&s| s > count as u64) {
        return Err(VathiDbError::Corrupt(committed));
    }
    Ok(())
}

/// A record keeps only its hash and place in the file; the rest is read back when needed.
fn slim(mut entry: Entry, f: &Frame<'_>) -> Entry {
    if let Entry::Record(r) = &mut entry {
        let len = f.payload.len();
        r.kept_at = Some((f.end - len as u64, len as u32));
        r.make_lean();
    }
    entry
}

/// Decode an entry, refusing the other version's encoding so each file has one spelling.
pub(super) fn decode_as(f: &Frame<'_>, version: u32) -> Result<Entry, VathiDbError> {
    if super::codec::is_binary(f.payload) != (version >= FIRST_BINARY_VERSION) {
        return Err(VathiDbError::Corrupt(f.end));
    }
    Entry::decode(f.payload)
}

/// Whether an entry of this kind may appear after the first frame of a log of this version.
pub(super) fn allowed(entry: &Entry, version: u32) -> bool {
    match entry {
        Entry::KeySlot(_) => version >= FIRST_SLOTS_VERSION,
        Entry::PqSigner { .. } => version > FIRST_LOG_VERSION,
        Entry::SlhSigner { .. } => version >= FIRST_SLH_VERSION,
        Entry::KeyEpoch { .. } | Entry::SignerRetired { .. } | Entry::Seal(_) => {
            version >= FIRST_EPOCH_VERSION
        }
        Entry::Grant { .. } | Entry::KeyRaise { .. } => version >= FIRST_GRANT_VERSION,
        Entry::Council { .. } | Entry::Approval { .. } => version >= FIRST_GRANT_VERSION,
        Entry::Init { .. } => false,
        Entry::Record(r) => record_allowed(r),
        Entry::Signer { .. } | Entry::Commit { .. } => true,
    }
}

/// Before format 5 a record signs no label, cipher or time, so it may carry none of them. A
/// cipher must be one this version writes or reads, so no other field can hide in its label.
pub(super) fn record_allowed(r: &Record) -> bool {
    let unsigned_fields = r.cipher.is_some() || r.labels.is_some() || r.time.is_some();
    let known = r.cipher.as_deref().is_none_or(|c| {
        let c = c.strip_prefix(crate::crypto::compress::PREFIX).unwrap_or(c);
        c == crate::crypto::LAYERED
            || c == crate::crypto::LAYERED_SIV
            || c == crate::crypto::LAYERED_FIPS
    });
    // A time is signed only beside a cipher label, so a time without one is refused.
    let time_signed = r.time.is_none() || r.cipher.is_some();
    (r.db.is_some() || !unsigned_fields) && known && time_signed
}

/// Versions 1 to 4 derive keys from the password; from 5 on, the root secret is in a key slot,
/// and the position of the slot that opened it is returned too.
fn keys_for(
    version: u32,
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
    labels: Labels,
    entries: &[(Entry, u64)],
    secret: &Secret<'_>,
) -> Result<(Keys, Option<usize>), VathiDbError> {
    if version < FIRST_SLOTS_VERSION {
        return Ok((Keys::derive(secret.password()?, salt, kdf)?, None));
    }
    let slots: Vec<&KeySlot> = entries
        .iter()
        .filter_map(|(e, _)| match e {
            Entry::KeySlot(s) => Some(s),
            _ => None,
        })
        .collect();
    check_slots(&slots)?;
    let (root, used) = slots::unlock(&slots, salt, secret, labels)?;
    Ok((Keys::from_root(&root, salt, labels)?, Some(used)))
}
