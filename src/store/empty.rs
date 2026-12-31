//! A new, empty store value, before its file is read or written.

use std::path::PathBuf;
use std::sync::Arc;

use super::storage::{RealDisk, Storage};
use super::{CHECKPOINT_EVERY, OpenOptions, Store, log, log_file, memlock, on_disk};
use crate::crypto::{KdfParams, Keys, SALT_LEN};

impl Store {
    /// A store with these keys and nothing else yet; the caller fills in the rest.
    pub(super) fn empty(
        path: PathBuf,
        salt: [u8; SALT_LEN],
        kdf: KdfParams,
        keys: Keys,
        opts: OpenOptions,
    ) -> Self {
        let keys = memlock::Held::new(keys);
        let storage: Arc<dyn Storage> = opts.storage.clone().unwrap_or_else(|| Arc::new(RealDisk));
        let file = log_file::LogFile::new(storage.clone(), &path);
        Store {
            path,
            salt,
            kdf,
            keys,
            trusted: Vec::new(),
            pq: Vec::new(),
            raises: Vec::new(),
            slh: Vec::new(),
            retired: Vec::new(),
            grants: Vec::new(),
            council: Default::default(),
            slots: Vec::new(),
            records: Vec::new(),
            lean: 0,
            seals: Vec::new(),
            strict_signing: opts.strict_signing,
            require_pq: opts.require_pq,
            compress: opts.compress,
            min_level: opts.min_level,
            docs: Default::default(),
            anchor: opts.anchor,
            file,
            storage,
            log_end: None,
            verified: Default::default(),
            sync_failed: false,
            frames: log::Frames::default(),
            disk: on_disk::OnDisk::NONE,
            cut: None,
            checkpointed: 0,
            checkpoint_failed_at: 0,
            keyring_synced: false,
            keyring_cache: Default::default(),
            checkpoint_every: CHECKPOINT_EVERY,
            pending: None,
            epochs: Vec::new(),
            next_root: None,
            frontier: Default::default(),
            subtrees: Default::default(),
            marks: Default::default(),
            lock_held: false,
            by_member: false,
            checkpoint_lost: false,
        }
    }
}
