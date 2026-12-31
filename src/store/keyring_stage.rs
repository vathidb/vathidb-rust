//! A new keyring is staged beside the old one before its mark is written, then installed, so a crash never leaves an older keyring accepted.

use std::path::PathBuf;

use super::Store;
use super::keyring::{Keyring, mark};
use super::storage::replace;
use crate::{VathiDbError, crypto};

impl Store {
    /// `<database>.subjects.next`: the keyring whose mark is being written.
    fn staged_keyring_path(&self) -> PathBuf {
        let mut name = self.keyring_path().into_os_string();
        name.push(".next");
        PathBuf::from(name)
    }

    /// Seal the next generation of `ring` into the staged file; returns its mark and sealed bytes.
    pub(super) fn stage_keyring(
        &self,
        ring: &mut Keyring,
    ) -> Result<(Vec<u8>, Vec<u8>), VathiDbError> {
        let text = ring.next_text();
        let (key, aad) = self.keyring_keys()?.swap_remove(0);
        let sealed = crypto::encrypt_for(self.is_fips(), &key, &text, &aad)?;
        replace(&*self.storage, &self.staged_keyring_path(), &sealed)?;
        Ok((mark(ring.generation, &text), sealed))
    }

    /// Put a marked keyring in place of the old one.
    pub(super) fn install_keyring(&self, sealed: &[u8]) -> Result<(), VathiDbError> {
        replace(&*self.storage, &self.keyring_path(), sealed)
    }

    /// The staged keyring if the newest mark names it, installed; otherwise the error `refused` that the keyring file got.
    pub(super) fn keyring_from_stage(
        &self,
        refused: VathiDbError,
    ) -> Result<Keyring, VathiDbError> {
        let path = self.staged_keyring_path();
        if !matches!(self.storage.size(&path), Ok(Some(_))) {
            return Err(refused);
        }
        let Ok(plain) = self.keyring_text(&path) else {
            return Err(refused);
        };
        let Some(ring) = Keyring::parse(&plain) else {
            return Err(refused);
        };
        if self.newest_mark()?.is_none() || self.check_marks(&ring, &plain).is_err() {
            return Err(refused);
        }
        // Best effort: a failed install leaves the staged file to be found again.
        let _ = self.install_keyring(&self.storage.read(&path)?);
        Ok(ring)
    }

    /// Empty the staged file once installed, so no copy of the keys stays beside the keyring.
    pub(super) fn clear_staged_keyring(&self) {
        let _ = replace(&*self.storage, &self.staged_keyring_path(), &[]);
    }

    /// Seal a staged keyring left by a crash under the newest keys, as the keyring is after a rotation.
    pub(super) fn reseal_staged_keyring(&self) -> Result<(), VathiDbError> {
        let path = self.staged_keyring_path();
        let Ok(plain) = self.keyring_text(&path) else {
            return Ok(());
        };
        let (key, aad) = self.keyring_keys()?.swap_remove(0);
        let sealed = crypto::encrypt_for(self.is_fips(), &key, &plain, &aad)?;
        replace(&*self.storage, &path, &sealed)
    }
}
