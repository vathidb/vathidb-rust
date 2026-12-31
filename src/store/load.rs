//! Creating and opening stores, including older file formats.

use std::sync::Arc;

use std::io;
use std::path::{Path, PathBuf};

use sha2::Digest;
use zeroize::Zeroizing;

use super::lock::FileLock;
use super::on_disk::OnDisk;
use super::signers::{self, PqSigner};
use super::slots::{self, Secret, SlotKind};
use super::{Anchor, FORMAT_VERSION, OpenOptions, Store, anchor, epochs, file, log, replay};
use crate::crypto::{self, KdfParams, Keys, SALT_LEN};
use crate::encoding::decode_hex;
use crate::signing::{Identity, Level};
use crate::{Labels, VathiDbError};

impl Store {
    /// Like `open`, but also fails if the file is older than, or diverges from, the anchor, or is missing.
    /// Create a new anchored database with `Store::options().anchor(..).open(..)`.
    pub fn open_with_anchor(
        path: impl AsRef<Path>,
        password: &[u8],
        anchor: impl Anchor + 'static,
    ) -> Result<Self, VathiDbError> {
        let opts = Self::options().anchor(anchor).existing_only(true);
        opts.open(path, password)
    }

    pub(super) fn open_inner(
        path: &Path,
        secret: Secret<'_>,
        opts: OpenOptions,
    ) -> Result<Self, VathiDbError> {
        // Through a link, the database, its lock and side files all follow the real file.
        let path = match std::fs::canonicalize(path) {
            Ok(real) => real,
            // A link to nothing: making a database there would replace the link, not fill it.
            Err(_) if path.is_symlink() => {
                let to = std::fs::read_link(path).unwrap_or_default();
                return Err(VathiDbError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "{} points at {}, which does not exist",
                        path.display(),
                        to.display()
                    ),
                )));
            }
            Err(_) => path.to_path_buf(),
        };
        if opts.disk().size(&path)?.is_none() {
            if opts.existing_only {
                return Err(missing(&path));
            }
            // A new database: refuse a weak password before anything touches the disk.
            crypto::check_password(new_secret(&secret)?)?;
        }
        // No other process may write while this one reads the file and checks the anchor.
        let _lock = FileLock::acquire(&path)?;
        let mut store = if opts.disk().size(&path)?.is_some() {
            Self::load(path, &secret, opts)
        } else if opts.existing_only {
            Err(missing(&path))
        } else {
            Self::create(path, &secret, opts)
        }?;
        store.by_member = secret.kind() == SlotKind::Member;
        Ok(store)
    }

    /// A new database: a random root secret in one key slot.
    fn create(path: PathBuf, secret: &Secret<'_>, opts: OpenOptions) -> Result<Self, VathiDbError> {
        let salt = crypto::random_bytes::<SALT_LEN>();
        let root = Zeroizing::new(crypto::random_bytes::<32>());
        let labels = Labels::Current;
        let slot = slots::wrap(&root, &salt, secret, opts.kdf, labels)?;
        let keys = Keys::from_root(&root, &salt, labels)?;
        // New databases start at the highest level unless asked; older ones keep theirs.
        let level = opts.level.unwrap_or(Level::High);
        let owner = Identity::with_level(&keys.owner_seed, labels, level).public();
        let mut store = Store::empty(path, salt, opts.kdf, keys, opts);
        store.slots = vec![slot];
        store.trusted = vec![owner.ed25519];
        store.pq = vec![PqSigner {
            ed25519: owner.ed25519,
            key: owner.ml_dsa,
            since: 0,
        }];
        Ok(store)
    }

    fn load(path: PathBuf, secret: &Secret<'_>, opts: OpenOptions) -> Result<Self, VathiDbError> {
        let bytes = opts.disk().read(&path)?;
        let (full, accept) = (opts.full_verify, opts.accept_older_copy);
        let mut store = if log::has_magic(&bytes) {
            Self::load_log(path, &bytes, secret, opts)?
        } else {
            Self::load_legacy(path, &bytes, secret.password()?, opts)?
        };
        store.disk = OnDisk::new(bytes.len() as u64, &bytes);
        // Records covered by a valid checkpoint were verified when it was written.
        let start = if full {
            0
        } else {
            store.use_checkpoint(&bytes)
        };
        store.verify_from(start, &bytes)?;
        store.check_grants_from(start)?;
        store
            .council_ready()
            .map_err(|_| VathiDbError::Authentication)?;
        if let Some(end) = store.log_end {
            let verified = bytes
                .get(..end as usize)
                .ok_or(VathiDbError::Corrupt(end))?;
            store.verified = sha2::Sha256::new().chain_update(verified);
        }
        let mut anchored = false;
        if let Some(a) = &store.anchor {
            let checked = anchor::check(
                a.as_ref(),
                &store.salt,
                &store.anchor_keys(),
                store.keys.labels,
                &store.records,
                store.anchor_settings(),
            );
            // Accepted on purpose: the anchor is moved to this file below.
            anchored = match checked {
                Err(e) if accept && e.is_older_copy() => false,
                other => other?,
            };
        }
        store.rebuild_documents(start)?;
        store.keep_lean();
        // Anchor what is on disk once synced, unless the anchor already holds this state.
        if !anchored && store.storage.sync_for_read(&store.path).is_ok() {
            store.update_anchor()?;
        }
        store.upgrade_owner();
        store.add_first_slot(secret)?;
        store.rewrap_single_layer(secret)?;
        Ok(store)
    }

    fn load_log(
        path: PathBuf,
        bytes: &[u8],
        secret: &Secret<'_>,
        opts: OpenOptions,
    ) -> Result<Self, VathiDbError> {
        let r = replay::replay(&log::parse(bytes)?, secret)?;
        log::check_layout(bytes, r.version, r.keys.labels)?;
        let mut store = Store::empty(path, r.salt, r.kdf, r.keys, opts);
        store.frames = log::Frames::of(bytes).map_or_else(Default::default, |(f, _)| f);
        store.trusted = r.trusted;
        store.pq = r.pq;
        store.raises = r.raises;
        store.slh = r.slh;
        store.retired = r.retired;
        store.grants = r.grants;
        store.council.councils = r.councils;
        store.council.written = r.approvals.len();
        store.council.approvals = r.approvals;
        store.slots = r.slots;
        store.epochs = epochs::unlock(r.epochs, &store.keys, &r.salt, store.is_fips())?;
        store.records = r.records;
        // Replay already slimmed the records down.
        store.lean = store.records.len();
        store.seals = r.seals;
        // A log from an older version is rewritten in the current format on the next write.
        store.log_end = (r.version == FORMAT_VERSION).then_some(r.committed);
        Ok(store)
    }

    /// Version 1 or 2 JSON file; it is rewritten as a log on the next write.
    fn load_legacy(
        path: PathBuf,
        bytes: &[u8],
        password: &[u8],
        opts: OpenOptions,
    ) -> Result<Self, VathiDbError> {
        let f = file::parse(bytes)?;
        let salt = decode_hex::<SALT_LEN>(&f.salt).ok_or(VathiDbError::Authentication)?;
        let trusted = f
            .trusted_signers
            .iter()
            .map(|s| decode_hex::<32>(s).ok_or(VathiDbError::Authentication))
            .collect::<Result<Vec<_>, _>>()?;
        let kdf = file::kdf_of(&f);
        let keys = Keys::derive(password, &salt, &kdf)?;
        let mut store = Store::empty(path, salt, kdf, keys, opts);
        store.trusted = trusted;
        store.records = f.records.into_iter().map(Arc::new).collect();
        store.header(f.version).check(&store.keys.mac, &f.tag)?;
        Ok(store)
    }

    /// Files from before key slots get a password slot on the next write.
    fn add_first_slot(&mut self, secret: &Secret<'_>) -> Result<(), VathiDbError> {
        if !self.slots.is_empty() {
            return Ok(());
        }
        if self.kdf.memory_kib < KdfParams::default().memory_kib {
            self.kdf = KdfParams::default();
        }
        let password = Secret::Password(secret.password()?);
        // The old root is the password's hash; a random one lets a password change lock it out.
        self.next_root = Some(Zeroizing::new(crypto::random_bytes::<32>()));
        self.slots = vec![self.new_slot(&password)?];
        self.log_end = None;
        Ok(())
    }

    /// Rewrap the slot this secret opened with two layers; other slots wait for their secret.
    fn rewrap_single_layer(&mut self, secret: &Secret<'_>) -> Result<(), VathiDbError> {
        let kind = secret.kind();
        if !self
            .slots
            .iter()
            .any(|s| s.kind == kind && slots::is_single_layer(s))
        {
            return Ok(());
        }
        let slot = self.new_slot(secret)?;
        self.slots.retain(|s| s.kind != kind);
        self.slots.push(slot);
        self.log_end = None;
        Ok(())
    }

    /// A store from before hybrid signing gets the owner's ML-DSA key for all new records.
    fn upgrade_owner(&mut self) {
        let owner = self.owner_identity().public();
        if self.is_trusted(&owner.ed25519) && !signers::has_key(&self.pq, &owner.ed25519) {
            self.pq.push(PqSigner {
                ed25519: owner.ed25519,
                key: owner.ml_dsa,
                since: self.records.len() as u64,
            });
            // Persisted with the next write, which rewrites the file in the current format.
            self.log_end = None;
        }
    }
}

/// The password of a secret that can create a database; a recovery key needs an existing one.
fn new_secret<'a>(secret: &Secret<'a>) -> Result<&'a [u8], VathiDbError> {
    secret
        .any_password()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no database at this path").into())
}

/// The error for a database that must already exist but doesn't.
fn missing(path: &std::path::Path) -> VathiDbError {
    let msg = format!("no database at {}", path.display());
    VathiDbError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, msg))
}
