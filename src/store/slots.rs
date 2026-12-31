//! Key slots: the root secret, encrypted once for each way to unlock the database.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::slot_keys::{aad, member_key, slot_key, slot_keys};
use crate::crypto::{
    self, KdfParams, Key, KeyFile, MemberKey, MemberPublicKey, RecoveryKey, SALT_LEN,
};
use crate::encoding::{decode_hex, decode_hex_vec, is_lower_hex};
use crate::{Labels, VathiDbError};

/// A file with more slots than this is refused, so it can't force endless Argon2id work.
pub const MAX_SLOTS: usize = 8;
/// Length of an ML-KEM-1024 ciphertext.
const KEM_CIPHERTEXT_LEN: usize = 1568;

/// What unlocks a database.
pub enum Secret<'a> {
    /// The password.
    Password(&'a [u8]),
    /// A recovery key.
    Recovery(&'a RecoveryKey),
    /// The password together with a key file.
    PasswordAndKeyFile(&'a [u8], &'a KeyFile),
    /// A member key the owner added.
    Member(&'a MemberKey),
}

impl<'a> Secret<'a> {
    /// The password, or `Authentication` for a recovery key (files without key slots).
    pub fn password(&self) -> Result<&[u8], VathiDbError> {
        match self {
            Secret::Password(p) => Ok(*p),
            _ => Err(VathiDbError::Authentication),
        }
    }

    /// The password part of a password or password-and-key-file secret.
    pub fn any_password(&self) -> Option<&'a [u8]> {
        match self {
            Secret::Password(p) | Secret::PasswordAndKeyFile(p, _) => Some(*p),
            Secret::Recovery(_) | Secret::Member(_) => None,
        }
    }

    /// The kind of slot this secret opens.
    pub fn kind(&self) -> SlotKind {
        match self {
            Secret::Password(_) => SlotKind::Password,
            Secret::Recovery(_) => SlotKind::Recovery,
            Secret::PasswordAndKeyFile(..) => SlotKind::PasswordAndKeyFile,
            Secret::Member(_) => SlotKind::Member,
        }
    }
}

/// How a slot is unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    /// A password, stretched with Argon2id.
    Password,
    /// A 256-bit recovery key.
    Recovery,
    /// A password stretched with Argon2id, combined with a 256-bit key file.
    PasswordAndKeyFile,
    /// Another person's member key, through ML-KEM-1024.
    Member,
}

impl SlotKind {
    /// Slots that a password unlocks, alone or with a key file.
    pub fn is_password(self) -> bool {
        matches!(self, SlotKind::Password | SlotKind::PasswordAndKeyFile)
    }
}

/// The root secret, encrypted with a key made from one password or recovery key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySlot {
    /// Password or recovery key.
    pub kind: SlotKind,
    /// Hex salt for this slot's key, new for every slot.
    pub salt: String,
    /// Argon2id settings; slots with a password only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
    /// Hex encrypted root secret.
    pub wrapped: String,
    /// Encryption label; absent means AES-256-GCM alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// Hex ML-KEM-1024 ciphertext; member slots only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
}

impl KeySlot {
    /// Refuse a slot that could hide label separators (lower-case hex, known cipher only) or with password settings out of range.
    pub fn check(&self) -> Result<(), VathiDbError> {
        self.kdf.as_ref().map_or(Ok(()), |k| k.validate())?;
        let hex = |s: &str| !s.is_empty() && is_lower_hex(s);
        let cipher = matches!(
            self.cipher.as_deref(),
            None | Some(crypto::LAYERED | crypto::LAYERED_SIV | crypto::LAYERED_FIPS)
        );
        let kem = match (self.kind, &self.kem) {
            (SlotKind::Member, Some(k)) => k.len() == 2 * KEM_CIPHERTEXT_LEN && hex(k),
            (SlotKind::Member, None) | (_, Some(_)) => false,
            (_, None) => true,
        };
        if self.salt.len() == 2 * SALT_LEN && hex(&self.salt) && hex(&self.wrapped) && cipher && kem
        {
            Ok(())
        } else {
            Err(VathiDbError::Authentication)
        }
    }
}

/// Encrypt the root secret into a new slot for `secret`.
pub fn wrap(
    root: &[u8; 32],
    db: &[u8],
    secret: &Secret<'_>,
    kdf: KdfParams,
    labels: Labels,
) -> Result<KeySlot, VathiDbError> {
    let salt = crypto::random_bytes::<SALT_LEN>();
    let kind = secret.kind();
    let fips = kdf.is_fips();
    let kdf = kind.is_password().then_some(kdf);
    let key = slot_key(secret, &salt, kdf.as_ref(), None, labels)?;
    seal(root, db, kind, salt, kdf, None, &key, labels, fips)
}

/// Encrypt the root secret into a new slot for the holder of `member`'s member key.
pub fn wrap_member(
    root: &[u8; 32],
    db: &[u8],
    member: &MemberPublicKey,
    labels: Labels,
    fips: bool,
) -> Result<KeySlot, VathiDbError> {
    let salt = super::members::member_salt(root, db, member)?;
    let (ct, shared) = member.seal();
    let key = member_key(&shared, &salt, labels)?;
    seal(
        root,
        db,
        SlotKind::Member,
        salt,
        None,
        Some(ct),
        &key,
        labels,
        fips,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal(
    root: &[u8; 32],
    db: &[u8],
    kind: SlotKind,
    salt: [u8; SALT_LEN],
    kdf: Option<KdfParams>,
    kem: Option<Vec<u8>>,
    key: &Key,
    labels: Labels,
    fips: bool,
) -> Result<KeySlot, VathiDbError> {
    let cipher = Some(crypto::cipher_label(fips).to_string());
    let kem = kem.map(hex::encode);
    let aad = aad(
        labels,
        db,
        kind,
        &salt,
        kdf.as_ref(),
        cipher.as_deref(),
        kem.as_deref(),
    );
    Ok(KeySlot {
        kind,
        salt: hex::encode(salt),
        kdf,
        wrapped: hex::encode(crypto::encrypt_for(fips, key, root, &aad)?),
        cipher,
        kem,
    })
}

/// The root secret and position of the first slot `secret` opens, else `Authentication`.
pub fn unlock(
    slots: &[&KeySlot],
    db: &[u8],
    secret: &Secret<'_>,
    labels: Labels,
) -> Result<(Zeroizing<[u8; 32]>, usize), VathiDbError> {
    if slots.len() > MAX_SLOTS {
        return Err(VathiDbError::Corrupt(0));
    }
    let has = |kind| slots.iter().any(|s| s.kind == kind);
    // Saying a key file is missing reveals nothing: the slot kinds are stored in the clear.
    if secret.kind() == SlotKind::Password
        && !has(SlotKind::Password)
        && has(SlotKind::PasswordAndKeyFile)
    {
        return Err(VathiDbError::KeyFileRequired);
    }
    if secret.kind() == SlotKind::PasswordAndKeyFile
        && !has(SlotKind::PasswordAndKeyFile)
        && has(SlotKind::Password)
    {
        return Err(VathiDbError::KeyFileNotUsed);
    }
    if secret.kind() == SlotKind::Recovery && !has(SlotKind::Recovery) {
        return Err(VathiDbError::NoRecoveryKey);
    }
    for (i, slot) in slots
        .iter()
        .enumerate()
        .filter(|(_, s)| s.kind == secret.kind())
    {
        if let Some(kdf) = &slot.kdf {
            kdf.validate()?;
        }
        let salt = decode_hex::<SALT_LEN>(&slot.salt).ok_or(VathiDbError::Authentication)?;
        let wrapped = decode_hex_vec(&slot.wrapped).ok_or(VathiDbError::Authentication)?;
        let kem = slot.kem.as_deref().map(decode_hex_vec);
        let kem = kem
            .map(|k| k.ok_or(VathiDbError::Authentication))
            .transpose()?;
        let keys = slot_keys(secret, &salt, slot.kdf.as_ref(), kem.as_deref(), labels)?;
        let cipher = slot.cipher.as_deref();
        let aad = aad(
            labels,
            db,
            slot.kind,
            &salt,
            slot.kdf.as_ref(),
            cipher,
            slot.kem.as_deref(),
        );
        for key in &keys {
            if let Ok(root) = crypto::decrypt_as(cipher, key, &wrapped, &aad)
                && let Ok(root) = <[u8; 32]>::try_from(root.as_slice())
            {
                return Ok((Zeroizing::new(root), i));
            }
        }
    }
    Err(VathiDbError::Authentication)
}

/// Canonical text for the header tag: every slot's kind, salt, settings and a hash of its contents.
pub fn label(slots: &[KeySlot]) -> String {
    slots
        .iter()
        .map(|s| {
            let kdf = s.kdf.map(|k| k.label()).unwrap_or_default();
            let digest = hex::encode(Sha256::digest(s.wrapped.as_bytes()));
            let cipher = s
                .cipher
                .as_ref()
                .map(|c| format!(":{c}"))
                .unwrap_or_default();
            let kem = s
                .kem
                .as_ref()
                .map(|k| format!(":kem={}", hex::encode(Sha256::digest(k.as_bytes()))))
                .unwrap_or_default();
            format!("{:?}:{}:{kdf}:{digest}{cipher}{kem}", s.kind, s.salt)
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// True for slots from before two layers.
pub fn is_single_layer(slot: &KeySlot) -> bool {
    slot.cipher.is_none()
}

#[cfg(test)]
#[path = "slots_tests.rs"]
mod tests;
