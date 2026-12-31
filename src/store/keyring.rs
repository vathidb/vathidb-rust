//! The subject keyring file and the marks that keep it current. Version 2 keeps a generation,
//! each key's first record and a mark for each shredded subject. Every change also writes a
//! small owner-signed record with the generation and the keyring's hash, so a keyring put
//! back from before a shred, or from before a new subject, is caught.

use std::sync::Mutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Store;
use crate::VathiDbError;
use crate::crypto::Key;

/// The start of a version 2 keyring's text; a version 1 keyring is only 64-byte entries.
const MAGIC: &[u8] = b"vathidb keyring v2\0";
/// A version 1 entry: the subject's hashed name and its key.
const OLD_ENTRY: usize = 64;
/// A version 2 entry: kind, hashed name, first record, key (zero for a shred mark).
const ENTRY: usize = 73;
const KEY: u8 = 0;
const SHRED: u8 = 1;
/// The start of a mark record; the keyring's generation and hash follow.
pub(super) const MARK: &[u8] = b"vathidb keyring mark v1\0";

/// The subject keys in memory, as version 2 entries, wiped when dropped.
#[derive(Clone)]
pub(super) struct Keyring {
    raw: Zeroizing<Vec<u8>>,
    pub(super) generation: u64,
}

/// What the log says of the keyring: the records looked at, the newest owner-signed mark among
/// them, and the newest keyring this store decrypted, so it never goes back to an older one.
#[derive(Default)]
pub(super) struct Marks(Mutex<(usize, Option<Mark>, Option<Mark>)>);

/// The keyring as last decrypted, with the file length, its last bytes and the record count.
pub(super) type Cache = Mutex<Option<((u64, Vec<u8>, usize), Keyring)>>;

/// A mark's keyring generation and hash.
type Mark = (u64, [u8; 32]);

impl Keyring {
    pub(super) fn empty() -> Self {
        Keyring {
            raw: Zeroizing::new(Vec::new()),
            generation: 0,
        }
    }

    /// Read a keyring's text, either version; `None` if it is malformed.
    pub(super) fn parse(plain: &[u8]) -> Option<Self> {
        let Some(rest) = plain.strip_prefix(MAGIC) else {
            plain.len().is_multiple_of(OLD_ENTRY).then_some(())?;
            let mut raw = Zeroizing::new(Vec::with_capacity(plain.len() / OLD_ENTRY * ENTRY));
            for e in plain.chunks(OLD_ENTRY) {
                raw.push(KEY);
                raw.extend_from_slice(&e[..32]);
                raw.extend_from_slice(&0u64.to_le_bytes());
                raw.extend_from_slice(&e[32..]);
            }
            return Some(Keyring { raw, generation: 0 });
        };
        let generation = u64::from_le_bytes(rest.get(..8)?.try_into().ok()?);
        let entries = &rest[8..];
        let kinds_ok = entries.chunks(ENTRY).all(|e| e[0] == KEY || e[0] == SHRED);
        (entries.len().is_multiple_of(ENTRY) && kinds_ok).then_some(())?;
        let raw = Zeroizing::new(entries.to_vec());
        Some(Keyring { raw, generation })
    }

    /// The version 2 text, with the generation moved on by one.
    pub(super) fn next_text(&mut self) -> Zeroizing<Vec<u8>> {
        self.generation += 1;
        self.text()
    }

    /// The version 2 text as it stands.
    pub(super) fn text(&self) -> Zeroizing<Vec<u8>> {
        // Sized up front, so no copy of the keys is left behind by a reallocation.
        let mut out = Zeroizing::new(Vec::with_capacity(MAGIC.len() + 8 + self.raw.len()));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.raw);
        out
    }

    fn position(&self, kind: u8, id: &[u8; 32]) -> Option<usize> {
        self.raw
            .chunks(ENTRY)
            .position(|e| e[0] == kind && &e[1..33] == id)
    }

    /// The subject's key and the first record it can have sealed.
    pub(super) fn key(&self, id: &[u8; 32]) -> Option<(u64, Key)> {
        let at = self.position(KEY, id)? * ENTRY;
        let from = u64::from_le_bytes(self.raw[at + 33..at + 41].try_into().ok()?);
        let key = Key::from_bytes(self.raw[at + 41..at + ENTRY].try_into().ok()?);
        Some((from, key))
    }

    /// True if a key of this subject was destroyed.
    pub(super) fn shredded(&self, id: &[u8; 32]) -> bool {
        self.position(SHRED, id).is_some()
    }

    pub(super) fn add_key(&mut self, id: &[u8; 32], from: u64, key: &[u8; 32]) {
        self.append(&[&[KEY], id, &from.to_le_bytes(), key]);
    }

    /// Add `parts` in a new buffer, so the old one is wiped as it is dropped, never freed as is.
    fn append(&mut self, parts: &[&[u8]]) {
        let added: usize = parts.iter().map(|p| p.len()).sum();
        let mut raw = Zeroizing::new(Vec::with_capacity(self.raw.len() + added));
        raw.extend_from_slice(&self.raw);
        parts.iter().for_each(|p| raw.extend_from_slice(p));
        self.raw = raw;
    }

    /// Destroy the subject's key and keep a mark that it had one; true if there was a key.
    pub(super) fn shred(&mut self, id: &[u8; 32]) -> bool {
        let Some(i) = self.position(KEY, id) else {
            return false;
        };
        self.raw.drain(i * ENTRY..(i + 1) * ENTRY);
        if !self.shredded(id) {
            self.append(&[&[SHRED], id, &[0; 40]]);
        }
        true
    }
}

/// The record to write after saving keyring text `text`, of generation `generation`.
pub(super) fn mark(generation: u64, text: &[u8]) -> Vec<u8> {
    [MARK, &generation.to_le_bytes(), &Sha256::digest(text)[..]].concat()
}

impl Store {
    /// Refuse a keyring older than the newest mark in the log, or not the one that mark names.
    pub(super) fn check_marks(&self, ring: &Keyring, text: &[u8]) -> Result<(), VathiDbError> {
        let seen = self.marks.0.lock().unwrap_or_else(|e| e.into_inner()).2;
        let newest = [self.newest_mark()?, seen]
            .into_iter()
            .flatten()
            .max_by_key(|m| m.0);
        self.check_against(newest, ring, text)?;
        let this = (ring.generation, Sha256::digest(text).into());
        let mut marks = self.marks.0.lock().unwrap_or_else(|e| e.into_inner());
        if marks.2.is_none_or(|m| m.0 < this.0) {
            marks.2 = Some(this);
        }
        Ok(())
    }

    fn check_against(
        &self,
        newest: Option<Mark>,
        ring: &Keyring,
        text: &[u8],
    ) -> Result<(), VathiDbError> {
        match newest {
            Some((generation, _)) if ring.generation < generation => {
                Err(VathiDbError::KeyringOutdated)
            }
            Some((generation, hash)) if ring.generation == generation => {
                match Sha256::digest(text)[..] == hash {
                    true => Ok(()),
                    false => Err(VathiDbError::KeyringOutdated),
                }
            }
            _ => Ok(()),
        }
    }

    /// The mark for `ring` if the log lacks it: a call that saved the keyring and then failed
    /// to write its mark left the log behind, and an older keyring would pass until it is written.
    pub(super) fn missing_mark(&self, ring: &Keyring) -> Result<Option<Vec<u8>>, VathiDbError> {
        let newest = self.newest_mark()?.map_or(0, |m| m.0);
        Ok((ring.generation > newest).then(|| mark(ring.generation, &ring.text())))
    }

    /// The newest mark the owner signed: the records after the last look are read forwards,
    /// and on the first look the log is read backwards to the last one.
    pub(super) fn newest_mark(&self) -> Result<Option<Mark>, VathiDbError> {
        let mut seen = self.marks.0.lock().unwrap_or_else(|e| e.into_inner());
        let len = self.records.len();
        if seen.0 > len {
            *seen = (0, None, seen.2);
        }
        let any_owner = self.any_owner();
        let read = |id: usize| self.mark_in(id, &any_owner);
        if seen.0 == 0 {
            for id in (0..len).rev() {
                if let Some(m) = read(id)? {
                    seen.1 = Some(m);
                    break;
                }
            }
        } else {
            for id in seen.0..len {
                if let Some(m) = read(id)?.filter(|m| seen.1.is_none_or(|s| m.0 >= s.0)) {
                    seen.1 = Some(m);
                }
            }
        }
        seen.0 = len;
        Ok(seen.1)
    }

    /// Every epoch's owner key: only an owner writes marks, so records by anyone else are skipped without decrypting.
    fn any_owner(&self) -> Vec<[u8; 32]> {
        let keys = self.epochs.iter().map(|e| &e.keys).chain([&self.keys]);
        keys.map(|k| crate::signing::Identity::from_seed(&k.owner_seed, k.labels).public_key())
            .collect()
    }

    /// The mark in record `id`, if it is one the owner of its time wrote.
    fn mark_in(&self, id: usize, any_owner: &[[u8; 32]]) -> Result<Option<Mark>, VathiDbError> {
        let author = crate::encoding::decode_hex::<32>(&self.records[id].author);
        if !author.is_some_and(|a| any_owner.contains(&a)) {
            return Ok(None);
        }
        let plain = self.get(id as u64)?;
        let Some(rest) = plain.strip_prefix(MARK).filter(|r| r.len() == 40) else {
            return Ok(None);
        };
        // Any writer can store bytes that look like a mark; only the owner's count.
        let owners = self.owners_at(id as u64);
        if !owners.iter().any(|(_, k)| Some(*k) == author) {
            return Ok(None);
        }
        let generation = u64::from_le_bytes(rest[..8].try_into().unwrap_or_default());
        Ok(Some((generation, rest[8..].try_into().unwrap_or_default())))
    }

    /// The newest mark in the first `end` records, read backwards, for checking a checkpoint's.
    pub(super) fn newest_mark_before(&self, end: usize) -> Result<Option<Mark>, VathiDbError> {
        let any_owner = self.any_owner();
        for id in (0..end.min(self.records.len())).rev() {
            if let Some(m) = self.mark_in(id, &any_owner)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// How far the log was searched for keyring marks and the newest found, for a checkpoint; none before any search.
    pub(super) fn marks_searched(&self) -> Option<(usize, Option<(u64, String)>)> {
        let seen = self.marks.0.lock().unwrap_or_else(|e| e.into_inner());
        (seen.0 > 0).then(|| (seen.0, seen.1.map(|(g, h)| (g, hex::encode(h)))))
    }

    /// Resume the mark search after `records`, from a checkpoint that covers them.
    pub(super) fn resume_marks(&self, records: usize, newest: Option<(u64, String)>) {
        let newest = match newest {
            Some((g, h)) => match crate::encoding::decode_hex::<32>(&h) {
                Some(h) => Some((g, h)),
                None => return,
            },
            None => None,
        };
        let mut seen = self.marks.0.lock().unwrap_or_else(|e| e.into_inner());
        if seen.0 == 0 && records > 0 && records <= self.records.len() {
            (seen.0, seen.1) = (records, newest);
        }
    }

    /// This store just wrote `data` as `author` after `before` records: the search moves on without a decrypt.
    pub(super) fn searched_own_record(&self, before: usize, data: &[u8], author: &[u8; 32]) {
        let mut seen = self.marks.0.lock().unwrap_or_else(|e| e.into_inner());
        // An empty store was searched in full, though nothing marks that.
        if seen.0 != before {
            return;
        }
        // As a search would: only a mark by the owner key now in force counts, and that key is in force for every new record.
        let owner = ed25519_dalek::SigningKey::from_bytes(&self.keys.owner_seed).verifying_key();
        let mark = data.strip_prefix(MARK).filter(|r| r.len() == 40);
        let Some(rest) = mark.filter(|_| owner.to_bytes() == *author) else {
            seen.0 = self.records.len();
            return;
        };
        let generation = u64::from_le_bytes(rest[..8].try_into().unwrap_or_default());
        if seen.1.is_none_or(|s| generation >= s.0) {
            seen.1 = Some((generation, rest[8..].try_into().unwrap_or_default()));
        }
        seen.0 = self.records.len();
    }
}
