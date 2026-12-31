//! Crypto-shredding: each data subject's records are encrypted with that subject's own random
//! key, kept in a small keyring file beside the log. Destroying the key makes the records
//! unreadable for good, while their signatures and the hash chain still verify.

use std::path::PathBuf;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Store;
use super::keyring::Keyring;
use super::lock::FileLock;
use super::storage::replace;
use crate::VathiDbError;
use crate::crypto::{self, Key};

impl Store {
    /// Encrypt `data` with `subject`'s key, made on first use, and append it signed by `author`.
    pub fn put_for(
        &mut self,
        subject: &str,
        author: &crate::signing::Identity,
        data: &[u8],
    ) -> Result<u64, VathiDbError> {
        // Checked before a key or mark is made, so a refused write leaves nothing behind.
        self.may_write(author, None)?;
        let id = self.subject_id(subject);
        let key = self.key_or_new(&id)?;
        let sealed = crypto::encrypt_for(self.is_fips(), &key, data, &self.subject_aad(&id))?;
        self.put(author, &sealed)
    }

    /// The subject's key, made, saved and marked in the log on first use.
    fn key_or_new(&mut self, id: &[u8; 32]) -> Result<Key, VathiDbError> {
        // A known key whose mark is written needs no lock; a shred meanwhile fails the write.
        if self.keyring_synced {
            let known =
                self.with_keyring(|r| Ok::<_, VathiDbError>((r.key(id), self.missing_mark(r)?)))??;
            if let (Some((_, key)), None) = known {
                return Ok(key);
            }
        }
        // The mark record comes next, so the key covers records from there on.
        self.change_keyring(|ring, from| {
            let new = ring.key(id).is_none();
            if new {
                ring.add_key(id, from, &Zeroizing::new(crypto::random_bytes::<32>()));
            }
            new
        })?;
        let (_, key) = self
            .with_keyring(|r| r.key(id))?
            .ok_or(VathiDbError::KeyringCorrupt)?;
        Ok(key)
    }

    /// Change the keyring and write its mark under one lock. If another program wrote first it
    /// is refused before anything changes, and a mark an earlier failed call left out is written.
    fn change_keyring(
        &mut self,
        change: impl FnOnce(&mut Keyring, u64) -> bool,
    ) -> Result<bool, VathiDbError> {
        let lock = FileLock::acquire(&self.path)?;
        if self.others_wrote()? {
            return Err(VathiDbError::Conflict);
        }
        // Under the lock, a keyring this store read or saved and nobody changed since needs no decrypt.
        let mut ring = match self.cached_keyring()? {
            Some(ring) => ring,
            None => self.keyring_to_change()?,
        };
        let changed = change(&mut ring, self.records.len() as u64);
        // The new keyring is staged and its mark written before it replaces the old one, so an old copy is refused even after a crash.
        let marked = match changed {
            true => Some(self.stage_keyring(&mut ring).map(|(m, s)| (m, Some(s)))?),
            false => self.missing_mark(&ring)?.map(|m| (m, None)),
        };
        match marked {
            Some((mark, sealed)) => {
                let owner = self.owner_identity();
                self.lock_held = true;
                let written = self.append(&owner, &mark);
                self.lock_held = false;
                written?;
                if let Some(sealed) = sealed {
                    self.install_keyring(&sealed)?;
                    self.clear_staged_keyring();
                    self.keep_keyring(ring)?;
                }
            }
            // An earlier call may have renamed the keyring in and then failed to sync.
            None => self.sync_keyring_once()?,
        }
        drop(lock);
        self.checkpoint_if_due();
        Ok(changed)
    }

    /// Record `id`, written with `put_for(subject, ..)`; `Shredded` once the subject's key is gone.
    pub fn get_for(&self, subject: &str, id: u64) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        let sid = self.subject_id(subject);
        let sealed = self.get(id)?;
        // A shred leaves an empty keyring file, so no file at all means it was lost.
        if self.storage.size(&self.keyring_path())?.is_none() {
            return Err(VathiDbError::KeyringMissing);
        }
        let shredded = || VathiDbError::Shredded(subject.to_owned());
        let found = self.with_keyring(|ring| (ring.key(&sid), ring.shredded(&sid)))?;
        match found {
            // A record from before this key was sealed under a key that has since been shredded.
            (Some((from, _)), true) if id < from => Err(shredded()),
            // The record's bytes were checked at open, so a key that fails means another subject.
            (Some((_, key)), _) => {
                crypto::decrypt_for(self.is_fips(), &key, &sealed, &self.subject_aad(&sid))
                    .map_err(|_| shredded())
            }
            (None, _) => Err(shredded()),
        }
    }

    /// Destroy `subject`'s key, so every record written for it can never be read again. True if
    /// a key was destroyed. Copies of the keyring file in old backups still hold the key, but
    /// the log's marks show such a copy is out of date.
    pub fn shred(&mut self, subject: &str) -> Result<bool, VathiDbError> {
        let id = self.subject_id(subject);
        self.change_keyring(|ring, _| ring.shred(&id))
    }

    /// Make the keyring's folder durable, once per opened store.
    fn sync_keyring_once(&mut self) -> Result<(), VathiDbError> {
        if !self.keyring_synced && self.storage.size(&self.keyring_path())?.is_some() {
            self.storage.sync_parent(&self.keyring_path())?;
            self.keyring_synced = true;
        }
        Ok(())
    }

    /// The keyring, read to change it; before any record, one that won't open is set aside.
    fn keyring_to_change(&self) -> Result<Keyring, VathiDbError> {
        match self.keyring() {
            Err(VathiDbError::KeyringCorrupt) if self.records.is_empty() => {
                self.set_keyring_aside()
            }
            other => other,
        }
    }

    /// True if `subject` has a key.
    pub fn has_subject(&self, subject: &str) -> Result<bool, VathiDbError> {
        let id = self.subject_id(subject);
        self.with_keyring(|r| r.key(&id).is_some())
    }

    /// Run `f` on the keyring, decrypted again only once its file or the log has changed; every
    /// rewrite, such as a shred by another program, gives the file new last bytes.
    fn with_keyring<T>(&self, f: impl FnOnce(&Keyring) -> T) -> Result<T, VathiDbError> {
        let Some(stamp) = self.keyring_stamp()? else {
            return self.no_keyring_yet().map(|ring| f(&ring));
        };
        let mut cache = self.keyring_cache.lock().unwrap_or_else(|e| e.into_inner());
        match cache.as_mut() {
            Some((seen, ring)) if *seen == stamp => Ok(f(ring)),
            _ => {
                let ring = self.keyring()?;
                let out = f(&ring);
                *cache = Some((stamp, ring));
                Ok(out)
            }
        }
    }

    /// The keyring file's length and last 32 bytes, with the record count; none if there is no file.
    fn keyring_stamp(&self) -> Result<Option<(u64, Vec<u8>, usize)>, VathiDbError> {
        let path = self.keyring_path();
        let Some(len) = self.storage.size(&path)? else {
            return Ok(None);
        };
        let tail = (self.storage).read_at(&path, len.saturating_sub(32), len.min(32) as usize)?;
        Ok(Some((len, tail, self.records.len())))
    }

    /// The decrypted keyring kept from the last read or save, if the file is still exactly that one.
    fn cached_keyring(&self) -> Result<Option<Keyring>, VathiDbError> {
        let stamp = self.keyring_stamp()?;
        let cache = self.keyring_cache.lock().unwrap_or_else(|e| e.into_inner());
        Ok(cache
            .as_ref()
            .filter(|(seen, _)| Some(seen) == stamp.as_ref())
            .map(|(_, r)| r.clone()))
    }

    /// Keep `ring`, just saved and marked, as the decrypted copy of the keyring file.
    fn keep_keyring(&self, ring: Keyring) -> Result<(), VathiDbError> {
        let stamp = self.keyring_stamp()?;
        let mut cache = self.keyring_cache.lock().unwrap_or_else(|e| e.into_inner());
        *cache = stamp.map(|s| (s, ring));
        Ok(())
    }

    /// `<database>.subjects`: the keyring file.
    pub fn keyring_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(".subjects");
        PathBuf::from(name)
    }

    /// The subject's name, hashed with this database's salt so the keyring never holds it.
    fn subject_id(&self, subject: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"vathidb subject v1\0");
        h.update(self.salt);
        h.update(subject.as_bytes());
        h.finalize().into()
    }

    fn subject_aad(&self, id: &[u8; 32]) -> Vec<u8> {
        let label = self.keys.labels.label("v1 subject record");
        [&label[..], &self.salt, id].concat()
    }

    /// The keyring's key under each key epoch, newest first: it is saved under the newest, so
    /// an old password learns nothing of it after a rotation, and read under any.
    pub(super) fn keyring_keys(&self) -> Result<Vec<(Key, Vec<u8>)>, VathiDbError> {
        let view = self.view();
        let all = view.epochs.iter().map(|e| &**e.keys).chain([view.keys]);
        let mut keys = all
            .map(|k| {
                let label = k.labels.label("v1 subject keyring");
                Ok((k.enc.subkey(&label)?, [&label[..], &self.salt].concat()))
            })
            .collect::<Result<Vec<_>, VathiDbError>>()?;
        keys.reverse();
        Ok(keys)
    }

    /// Seal the keyring again under the newest keys, as after a key rotation.
    pub(super) fn reseal_keyring(&self) -> Result<(), VathiDbError> {
        let Some(_) = self.storage.size(&self.keyring_path())? else {
            return Ok(());
        };
        let _lock = FileLock::acquire(&self.path)?;
        self.reseal_staged_keyring()?;
        let plain = self.keyring_text(&self.keyring_path())?;
        let (key, aad) = self.keyring_keys()?.swap_remove(0);
        replace(
            &*self.storage,
            &self.keyring_path(),
            &crypto::encrypt_for(self.is_fips(), &key, &plain, &aad)?,
        )
    }

    /// The keyring file's text, decrypted under whichever epoch's keys it was saved with.
    pub(super) fn keyring_text(
        &self,
        path: &std::path::Path,
    ) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        let bytes = self.storage.read(path)?;
        let opened = self.keyring_keys()?.into_iter();
        let mut opened = opened
            .filter_map(|(key, aad)| crypto::decrypt_for(self.is_fips(), &key, &bytes, &aad).ok());
        opened.next().ok_or(VathiDbError::KeyringCorrupt)
    }

    fn keyring(&self) -> Result<Keyring, VathiDbError> {
        let Some(_) = self.storage.size(&self.keyring_path())? else {
            return self
                .no_keyring_yet()
                .or_else(|e| self.keyring_from_stage(e));
        };
        let plain = self.keyring_text(&self.keyring_path())?;
        let ring = Keyring::parse(&plain).ok_or(VathiDbError::KeyringCorrupt)?;
        match self.check_marks(&ring, &plain) {
            Ok(()) => Ok(ring),
            Err(e) => self.keyring_from_stage(e),
        }
    }

    /// An empty keyring if none was ever saved; once the log has a mark, the file was lost.
    fn no_keyring_yet(&self) -> Result<Keyring, VathiDbError> {
        match self.newest_mark()? {
            Some(_) => Err(VathiDbError::KeyringMissing),
            None => Ok(Keyring::empty()),
        }
    }

    /// Copy the keyring to `<db>.subjects.rejected`, never deleting it, and start an empty one.
    fn set_keyring_aside(&self) -> Result<Keyring, VathiDbError> {
        let mut aside = self.keyring_path().into_os_string();
        aside.push(".rejected");
        let bytes = self.storage.read(&self.keyring_path())?;
        replace(&*self.storage, std::path::Path::new(&aside), &bytes)?;
        Ok(Keyring::empty())
    }
}
