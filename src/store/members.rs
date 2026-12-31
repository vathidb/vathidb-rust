//! Members: other people with their own way in, through an ML-KEM-1024 member key.

use super::OpenOptions;
use super::Store;
use super::slots::{self, Secret, SlotKind};
use crate::VathiDbError;
use crate::crypto::{MemberKey, MemberPublicKey};
use std::path::Path;

impl Store {
    /// Let the holder of `member`'s member key open this database to read and write; only the
    /// password changes who can open it. Members stay until `remove_members` or `rotate_keys`.
    /// Adding a member already added changes nothing.
    pub fn add_member(&mut self, member: &MemberPublicKey) -> Result<(), VathiDbError> {
        let salt = hex::encode(member_salt(self.slot_root(), &self.salt, member)?);
        let known = |s: &slots::KeySlot| s.kind == SlotKind::Member && s.salt == salt;
        if self.slots.iter().any(known) {
            return Ok(());
        }
        let slot = slots::wrap_member(
            self.slot_root(),
            &self.salt,
            member,
            self.keys.labels,
            self.is_fips(),
        )?;
        self.replace_slots(|_| false, slot)
    }

    /// Remove every member's way in. Data they already read stays read: call `rotate_keys` so
    /// new records use keys they never had.
    pub fn remove_members(&mut self) -> Result<(), VathiDbError> {
        let none = self.slots.iter().all(|s| s.kind != SlotKind::Member);
        match none {
            true => Ok(()),
            false => self.remove_slots(|k| k == SlotKind::Member),
        }
    }

    /// How many members can open this database.
    pub fn member_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.kind == SlotKind::Member)
            .count()
    }
}

impl OpenOptions {
    /// Open an existing store with a member key the owner added.
    pub fn open_with_member_key(
        self,
        path: impl AsRef<Path>,
        key: &MemberKey,
    ) -> Result<Store, VathiDbError> {
        Store::open_inner(path.as_ref(), Secret::Member(key), self)
    }
}

/// A member slot's salt: a keyed hash of its public key, so only the owner spots a repeat.
pub(super) fn member_salt(
    root: &[u8; 32],
    db: &[u8],
    member: &MemberPublicKey,
) -> Result<[u8; crate::crypto::SALT_LEN], VathiDbError> {
    let mut info = b"vathidb member slot salt v1|".to_vec();
    info.extend(member.to_bytes());
    let full = crate::crypto::hkdf(Some(db), root, &info)?;
    let mut salt = [0u8; crate::crypto::SALT_LEN];
    salt.copy_from_slice(&full[..crate::crypto::SALT_LEN]);
    Ok(salt)
}
