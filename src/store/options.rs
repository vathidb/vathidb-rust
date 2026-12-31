//! Builder for opening or creating a store with non-default settings.

use std::path::Path;
use std::sync::Arc;

use super::slots::Secret;
use super::{Anchor, RealDisk, Storage, Store};
use crate::VathiDbError;
use crate::crypto::{KdfParams, KeyFile, RecoveryKey};

/// Settings for `Store::options().open(...)`.
#[derive(Default)]
pub struct OpenOptions {
    pub(super) kdf: KdfParams,
    pub(super) anchor: Option<Box<dyn Anchor>>,
    pub(super) storage: Option<Arc<dyn Storage>>,
    pub(super) full_verify: bool,
    pub(super) strict_signing: bool,
    pub(super) require_pq: Option<bool>,
    pub(super) compress: bool,
    pub(super) min_level: crate::signing::Level,
    pub(super) level: Option<crate::signing::Level>,
    pub(super) accept_older_copy: bool,
    pub(super) existing_only: bool,
}

impl OpenOptions {
    /// Create new databases on the FIPS profile: PBKDF2-HMAC-SHA256 for passwords (weaker against guessing than Argon2id) and AES-256-GCM for both layers.
    pub fn fips(self) -> Self {
        self.kdf(KdfParams::FIPS)
    }

    /// Argon2id settings for a new store; an existing store keeps the settings in its file.
    pub fn kdf(mut self, kdf: KdfParams) -> Self {
        self.kdf = kdf;
        self
    }

    /// Detect rollbacks using this anchor.
    pub fn anchor(mut self, anchor: impl Anchor + 'static) -> Self {
        self.anchor = Some(Box::new(anchor));
        self
    }

    /// Accept this file although the anchor saw a newer or different state, and anchor it as
    /// it is: for a backup put back on purpose, or a copy that was written to. Records written
    /// after the backup are given up. Everything else is still checked, and a witness that
    /// keeps the newer state still refuses until its anchor for this database is removed.
    pub fn accept_older_copy(mut self, accept: bool) -> Self {
        self.accept_older_copy = accept;
        self
    }

    /// Never create: a missing file is `Io(NotFound)`, even if it went away after a prompt.
    pub fn existing_only(mut self, on: bool) -> Self {
        self.existing_only = on;
        self
    }

    /// Ignore the checkpoint and verify every record from the first, as a full audit.
    pub fn full_verify(mut self, full: bool) -> Self {
        self.full_verify = full;
        self
    }

    /// Give every record its own post-quantum signatures, even inside a batch, so each one
    /// stands alone as evidence; by default a batch shares one seal per author.
    pub fn strict_signing(mut self, strict: bool) -> Self {
        self.strict_signing = strict;
        self
    }

    /// Refuse to open or write records whose author has no ML-DSA key, so every record is
    /// post-quantum signed. On by default for databases whose first record was post-quantum
    /// signed (every database made since hybrid signing), off for older ones so they still open.
    pub fn require_post_quantum(mut self, require: bool) -> Self {
        self.require_pq = Some(require);
        self
    }

    /// Compress new records with LZ4 before padding and encryption. Off by default: the padded
    /// size step of a record then depends on how well it compresses, which can hint at what it
    /// holds when an attacker can also choose part of the data.
    pub fn compress(mut self, on: bool) -> Self {
        self.compress = on;
        self
    }

    /// Refuse writes by signers whose post-quantum keys are below `level`; `Store::upgrade_signer`
    /// raises a signer's keys.
    pub fn min_level(mut self, level: crate::signing::Level) -> Self {
        self.min_level = level;
        self
    }

    /// The level of the owner's post-quantum keys in a new store: `Level::High` (ML-DSA-87 and
    /// SLH-DSA-SHA2-256s) by default. An existing store keeps the level it registered.
    pub fn level(mut self, level: crate::signing::Level) -> Self {
        self.level = Some(level);
        self
    }

    /// Read and write the database file through `storage`; the lock file stays on local disk.
    pub fn storage(mut self, storage: impl Storage + 'static) -> Self {
        self.storage = Some(Arc::new(storage));
        self
    }

    pub(super) fn disk(&self) -> &dyn Storage {
        self.storage.as_deref().unwrap_or(&RealDisk)
    }

    /// Open the store at `path`, creating it with these settings if it does not exist.
    /// A new store's password must be strong (see `crypto::check_password`).
    pub fn open(self, path: impl AsRef<Path>, password: &[u8]) -> Result<Store, VathiDbError> {
        Store::open_inner(path.as_ref(), Secret::Password(password), self)
    }

    /// Open the store at `path` with the password and a key file, creating it if it does not
    /// exist; a new store then needs both to unlock.
    pub fn open_with_key_file(
        self,
        path: impl AsRef<Path>,
        password: &[u8],
        key_file: &KeyFile,
    ) -> Result<Store, VathiDbError> {
        let secret = Secret::PasswordAndKeyFile(password, key_file);
        Store::open_inner(path.as_ref(), secret, self)
    }

    /// Open an existing store with its recovery key instead of the password.
    pub fn open_with_recovery_key(
        self,
        path: impl AsRef<Path>,
        key: &RecoveryKey,
    ) -> Result<Store, VathiDbError> {
        Store::open_inner(path.as_ref(), Secret::Recovery(key), self)
    }
}
