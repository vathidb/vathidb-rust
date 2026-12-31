//! Changing how a database is unlocked: a new password, a key file, or a recovery key.

use super::Store;
use super::slots::{self, KeySlot, Secret, SlotKind};
use crate::VathiDbError;
use crate::crypto::{self, KeyFile, RecoveryKey};

impl Store {
    /// Replace the password slot; old copies of the file still open with the old password.
    /// Refused with `KeyFileInUse` while a key file is required.
    pub fn change_password(&mut self, new_password: &[u8]) -> Result<(), VathiDbError> {
        if self.uses_key_file() {
            return Err(VathiDbError::KeyFileInUse);
        }
        self.set_password_slot(&Secret::Password(new_password))
    }

    /// Require `key_file` with `password` from now on; the password-only slot is removed. The
    /// password given here becomes the database's password, like `change_password`.
    pub fn use_key_file(
        &mut self,
        password: &[u8],
        key_file: &KeyFile,
    ) -> Result<(), VathiDbError> {
        self.set_password_slot(&Secret::PasswordAndKeyFile(password, key_file))
    }

    /// Go back to the password alone, such as after a lost key file. The password given here
    /// becomes the database's password, like `change_password`.
    pub fn stop_using_key_file(&mut self, password: &[u8]) -> Result<(), VathiDbError> {
        self.set_password_slot(&Secret::Password(password))
    }

    /// True if unlocking needs a key file as well as the password.
    pub fn uses_key_file(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.kind == SlotKind::PasswordAndKeyFile)
    }

    /// Create a recovery key, replacing any earlier one; anyone holding it can open the database.
    /// If the file is in place but saving did not finish, the error carries the new key.
    pub fn add_recovery_key(&mut self) -> Result<RecoveryKey, VathiDbError> {
        let key = RecoveryKey::generate();
        let slot = self.new_slot(&Secret::Recovery(&key))?;
        let before = self.disk;
        match self.replace_slots(|k| k == SlotKind::Recovery, slot) {
            Ok(()) => Ok(key),
            Err(e) => Err(super::epochs::with_new_key(
                e,
                Some(key),
                self.disk != before,
            )),
        }
    }

    /// The kinds of key slot this database has, such as a password and a recovery key.
    pub fn key_slots(&self) -> Vec<SlotKind> {
        self.slots.iter().map(|s| s.kind).collect()
    }

    /// A new key slot holding this database's root secret for `secret`.
    pub(super) fn new_slot(&self, secret: &Secret<'_>) -> Result<KeySlot, VathiDbError> {
        slots::wrap(
            self.slot_root(),
            &self.salt,
            secret,
            self.kdf,
            self.keys.labels,
        )
    }

    /// Replace every slot a password opens with one slot for `secret`.
    fn set_password_slot(&mut self, secret: &Secret<'_>) -> Result<(), VathiDbError> {
        let password = secret.any_password().ok_or(VathiDbError::Authentication)?;
        crypto::check_password(password)?;
        let slot = self.new_slot(secret)?;
        self.replace_slots(SlotKind::is_password, slot)
    }

    /// Swap the selected slots for `slot` and rewrite the file so the old ones are gone.
    pub(super) fn replace_slots(
        &mut self,
        replaced: impl Fn(SlotKind) -> bool,
        slot: KeySlot,
    ) -> Result<(), VathiDbError> {
        self.set_slots(replaced, Some(slot))
    }

    /// Remove the selected slots and rewrite the file so they are gone.
    pub(super) fn remove_slots(
        &mut self,
        removed: impl Fn(SlotKind) -> bool,
    ) -> Result<(), VathiDbError> {
        self.set_slots(removed, None)
    }

    fn set_slots(
        &mut self,
        replaced: impl Fn(SlotKind) -> bool,
        slot: Option<KeySlot>,
    ) -> Result<(), VathiDbError> {
        self.owner_only()?;
        let mut new_slots: Vec<KeySlot> = self
            .slots
            .iter()
            .filter(|s| !replaced(s.kind))
            .cloned()
            .collect();
        new_slots.extend(slot);
        // Open refuses a file with more slots than this, so it must never be written.
        if new_slots.len() > super::slots::MAX_SLOTS {
            return Err(VathiDbError::BadSecret(format!(
                "a database holds at most {} ways in",
                super::slots::MAX_SLOTS
            )));
        }
        let old_slots = std::mem::replace(&mut self.slots, new_slots);
        let (old_end, before) = (self.log_end, self.disk);
        self.log_end = None;
        self.write_change(Vec::new()).inspect_err(|_| {
            if self.disk == before {
                self.slots = old_slots;
                self.log_end = old_end;
            }
        })
    }

    /// Who can open the database is the owner's to change: a member may read and write, but
    /// may not change the password, key file, recovery key, members or keys.
    pub(super) fn owner_only(&self) -> Result<(), VathiDbError> {
        match self.by_member {
            true => Err(VathiDbError::NotPermitted(
                "a member key can't change who opens the database; open it with the password"
                    .into(),
            )),
            false => Ok(()),
        }
    }
}
