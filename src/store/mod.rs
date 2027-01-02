//! Append-only store. Only trusted signers can write, and the trusted list is locked by an
//! HMAC keyed from the password, so nobody without it can re-sign or truncate the chain.
//! An optional anchor kept outside the file also detects an older copy being restored.
//! On disk it is an append-only log: each change is a few appended entries ending in a commit.
//! Records are signed with Ed25519 and ML-DSA (ML-DSA-87 in new databases), and both signatures
//! must verify.

mod access;
mod anchor;
mod file_anchor;
pub(crate) use anchor::is_canonical as anchor_is_canonical;
pub(crate) mod anchor_owner;
mod anchor_shared;
mod anchoring;
mod audit;
mod audit_summary;
mod batch;
mod checkpoint;
#[cfg(test)]
mod checkpoint_growth_tests;
mod codec;
mod completeness;
mod council;
mod council_check;
mod council_store;
mod documents;
mod empty;
mod entry;
mod epochs;
mod full_check;
mod grants;
mod header;
mod key_raise;
mod keyring;
mod keyring_stage;
mod keyslots;
mod lean;
mod levels;
mod load;
pub(crate) mod lock;
pub(crate) mod log;
mod log_file;
mod members;
mod memlock;
mod on_disk;
mod options;
mod persist;
mod proofs;
mod publish;
mod queries;
mod records;
mod renew;
mod renew_check;
mod repair;
mod replay;
mod replay_state;
mod retire;
mod seal;
mod signers;
mod slh;
mod slot_keys;
mod slots;
mod snapshot;
mod storage;
mod subjects;
mod subtrees;
mod time;
mod trust;
mod verify;
#[cfg(test)]
mod verify_more_tests;
mod view;

pub use access::Audited;
pub use anchor::{Anchor, Prove, Valid};
pub use audit::{Audit, Signer, audit_bytes, audit_file, database_salt};
pub use batch::Batch;
pub use checkpoint::{CHECKPOINT_EVERY, CHECKPOINT_EXT, checkpoint_path};
pub use completeness::QueryProof;
pub use council::{
    Approval, Council, Member, MemberSignature, message as council_message, sign as council_sign,
};
// Building blocks for tests and tools, not a stable part of the API.
#[doc(hidden)]
pub use entry::{entry_from_json, entry_to_json};
pub use file_anchor::FileAnchor;
pub use full_check::CheckpointCheck;
pub use grants::Grant;
pub use key_raise::KeyRaise;
pub use options::OpenOptions;
pub use renew::Renewal;
pub use renew_check::check_renewals;
pub use repair::{Repaired, repair};
pub use slots::{KeySlot, SlotKind};
pub use snapshot::Snapshot;
pub use storage::{RealDisk, Storage};
pub(crate) use storage::{read_regular, replace, temp_path};
// Building blocks for tests and tools, not a stable part of the API.
#[doc(hidden)]
pub use time::check_times;
pub use view::Reader;

/// On-disk format version written by this code (8: binary entries; 7: SLH-DSA signer keys).
/// Versions 1 to 7 still open, and are rewritten in this format on the next write.
pub const FORMAT_VERSION: u32 = 8;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::VathiDbError;
use crate::chain::{GENESIS, Record};
use crate::crypto::{KdfParams, SALT_LEN};
use crate::docs::{DocIndex, op};
use crate::encoding::decode_hex;
use crate::signing::Identity;
use signers::{PqSigner, SignerKey};

/// An open database.
pub struct Store {
    path: PathBuf,
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
    /// Locked in memory, and shared with readers.
    keys: Arc<memlock::Held>,
    trusted: Vec<[u8; 32]>,
    /// ML-DSA keys of trusted signers.
    pq: Vec<PqSigner>,
    /// Proofs for keys in `pq` that replaced weaker ones.
    raises: Vec<KeyRaise>,
    /// SLH-DSA keys of signers that turned on hash-based signatures.
    slh: Vec<SignerKey>,
    /// Retired signers; `since` is the first record they may no longer sign.
    retired: Vec<SignerKey>,
    grants: Vec<grants::Grant>,
    /// k-of-n owner signing: councils, their approvals, and a rotation waiting for them.
    council: council_store::Held,
    /// The root secret, encrypted once per password or recovery key.
    slots: Vec<KeySlot>,
    /// Shared with readers, so a reader keeps its view while the store writes.
    records: Vec<Arc<Record>>,
    /// Records whose signatures were checked and dropped from memory, from the first on.
    lean: usize,
    /// Seals over batches, standing in for their records' post-quantum signatures.
    seals: Vec<seal::Seal>,
    /// Sign every record with every key, even inside a batch.
    strict_signing: bool,
    /// Whether to require post-quantum signatures; `None` decides from the first record.
    require_pq: Option<bool>,
    /// Compress new records before encrypting them.
    compress: bool,
    /// Writes need post-quantum keys at least this strong.
    min_level: crate::signing::Level,
    /// Collections index, rebuilt from the records on open.
    docs: Arc<DocIndex>,
    anchor: Option<Box<dyn Anchor>>,
    storage: Arc<dyn Storage>,
    /// The log file, for reading back records memory keeps only the place of.
    file: log_file::LogFile,
    /// End of the last commit in the log, or `None` if the next write must create the log.
    log_end: Option<u64>,
    /// SHA-256 of the log up to `log_end`, as this store verified or wrote it, never as the file
    /// is now: a checkpoint vouches only for bytes this store checked.
    verified: sha2::Sha256,
    /// A sync failed since the last full rewrite, so the next write rewrites the whole file.
    sync_failed: bool,
    /// How the log's frames are laid out; appends keep the file's layout.
    frames: log::Frames,
    /// The file as this store last read or wrote it; a write to any other file is refused.
    disk: on_disk::OnDisk,
    /// The file after a failed append cut off a torn tail, which still counts as this store's.
    cut: Option<on_disk::OnDisk>,
    /// Records covered by the newest checkpoint this store read or wrote.
    checkpointed: usize,
    /// Record count when saving a checkpoint last failed; the next try waits a full gap.
    checkpoint_failed_at: usize,
    /// True once this store has made the keyring's folder durable since it opened.
    keyring_synced: bool,
    /// The decrypted keyring and what its file and the log looked like when it was read.
    keyring_cache: keyring::Cache,
    /// Write a checkpoint once this many records follow the last one.
    checkpoint_every: usize,
    /// Entries of the batch being built; written with one commit when it ends.
    pending: Option<Vec<entry::Entry>>,
    /// Keys of earlier epochs, oldest first, to read the records written under them.
    epochs: Vec<epochs::Epoch>,
    /// Merkle subtree roots over the records it has seen; caught up before each commit.
    frontier: crate::merkle::Frontier,
    subtrees: subtrees::Subtrees,
    /// The newest keyring mark in the log, found once and kept up to date.
    marks: keyring::Marks,
    /// True while a caller holds the file lock across a write.
    lock_held: bool,
    /// Opened with a member key: who can open the database stays the owner's to change.
    by_member: bool,
    /// True once a rewrite dropped the checkpoint; the next write's end makes a new one.
    checkpoint_lost: bool,
    /// A new root secret the key slots already hold; it takes over at the next full write.
    next_root: Option<zeroize::Zeroizing<[u8; 32]>>,
}

impl Store {
    /// Open a store (creating it if missing); fails on a wrong password or any tampering. A new
    /// database reaches the disk with its first write: until then its salt and keys are in memory.
    pub fn open(path: impl AsRef<Path>, password: &[u8]) -> Result<Self, VathiDbError> {
        Self::options().open(path, password)
    }

    /// Start building custom open settings, such as stronger Argon2id or an anchor.
    pub fn options() -> OpenOptions {
        OpenOptions::default()
    }

    /// The Argon2id settings this store's password is protected with.
    pub fn kdf(&self) -> KdfParams {
        self.kdf
    }

    /// True for a database on the FIPS profile: PBKDF2 for passwords and AES-256-GCM for both layers.
    pub fn is_fips(&self) -> bool {
        self.kdf.is_fips()
    }

    /// The owner's signing identity, from the database's own root secret: the same for this
    /// database until `rotate_keys`, and different in another database with the same password.
    pub fn owner_identity(&self) -> Identity {
        let owner = Identity::from_seed(&self.keys.owner_seed, self.keys.labels);
        match self.signer_level(&owner.public_key()) {
            Some(level) => owner.at_level(level),
            None => owner,
        }
    }

    /// Number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// True if there are no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Encrypt, sign, chain and save a new record; returns its id.
    pub fn put(&mut self, author: &Identity, data: &[u8]) -> Result<u64, VathiDbError> {
        if op::is_reserved(data) || data.starts_with(keyring::MARK) {
            return Err(VathiDbError::ReservedPrefix);
        }
        let id = self.append(author, data)?;
        self.checkpoint_if_due();
        Ok(id)
    }

    /// Re-check every hash link, signature, signer and grant.
    pub fn verify(&self) -> Result<(), VathiDbError> {
        let file = match self.lean {
            0 => Vec::new(),
            _ => self.storage.read(&self.path)?,
        };
        // Records are read at their places in the file this store saw; a rewrite moved them.
        if let Some(end) = self.log_end.filter(|_| self.lean > 0) {
            use sha2::Digest;
            let seen = file.get(..end as usize).map(sha2::Sha256::digest);
            if seen != Some(self.verified.clone().finalize()) {
                return Err(VathiDbError::Conflict);
            }
        }
        self.verify_from(0, &file)?;
        self.check_grants_from(0)
    }

    fn signers(&self) -> verify::Trust<'_> {
        verify::Trust {
            trusted: &self.trusted,
            pq: &self.pq,
            slh: &self.slh,
            seals: &self.seals,
            require_pq: self.requires_post_quantum(),
        }
    }

    /// Whether records without post-quantum signatures are refused: as set in the options, or
    /// else for every database whose first record was post-quantum signed.
    pub fn requires_post_quantum(&self) -> bool {
        self.require_pq.unwrap_or_else(|| self.born_post_quantum())
    }

    /// True for an empty database or one whose first record's author had an ML-DSA key.
    fn born_post_quantum(&self) -> bool {
        self.records.first().is_none_or(|r| {
            decode_hex::<32>(&r.author).is_some_and(|a| signers::key_for(&self.pq, &a, 0).is_some())
        })
    }

    fn head(&self) -> [u8; 32] {
        self.records.last().map(|r| r.hash()).unwrap_or(GENESIS)
    }
}
