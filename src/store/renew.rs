//! Renewable proofs: re-sign the Merkle root over every record so far with the strongest keys,
//! including SLH-DSA-SHA2-256s, whose security rests only on SHA-256. Made while the record
//! algorithms still hold, a renewal keeps the older records provable if one of them weakens
//! later, as the hash chain and Merkle tree bind every record to the renewed root.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::Store;
use super::lock::FileLock;
use super::storage::replace;
use crate::VathiDbError;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::merkle;
use crate::signing::{self, Identity, Level, pq, slh};

/// Context of a renewal's post-quantum signatures.
pub(super) const CONTEXT: &[u8] = b"vathidb renewal v1";

/// One renewal: the owner's signatures over the first `count` records' Merkle root.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Renewal {
    /// How many records the renewal covers.
    pub count: u64,
    /// Their Merkle root, in hex.
    pub root: String,
    /// When it was made, in milliseconds since 1970 UTC.
    pub time: u64,
    /// The SLH-DSA-SHA2-256s key it is signed with, in hex.
    pub slh_key: String,
    /// The owner's Ed25519 signature, in hex.
    pub ed25519: String,
    /// The owner's ML-DSA signature with its registered key, in hex.
    pub ml_dsa: String,
    /// The SLH-DSA-SHA2-256s signature, in hex.
    pub slh: String,
}

/// What every signature of a renewal covers.
pub(super) fn message(salt: &[u8], count: u64, root: &str, time: u64, slh_key: &str) -> Vec<u8> {
    let key = hex::encode(Sha256::digest(slh_key.as_bytes()));
    let db = hex::encode(salt);
    format!("vathidb renewal v1|db={db}|count={count}|root={root}|time={time}|slh={key}")
        .into_bytes()
}

impl Store {
    /// Sign the Merkle root over every record with the owner's Ed25519 and ML-DSA keys and an
    /// SLH-DSA-SHA2-256s key from the same seed, and append it to `<database>.renewals`.
    pub fn renew(&mut self) -> Result<Renewal, VathiDbError> {
        self.must_be_saved()?;
        let owner = self.owner_identity();
        let strongest = owner.at_level(Level::High);
        let count = self.records.len() as u64;
        let root = hex::encode(self.merkle_root());
        let time = super::time::now_ms();
        let slh_key = hex::encode(strongest.slh_public_key());
        let msg = message(&self.salt, count, &root, time, &slh_key);
        let renewal = Renewal {
            count,
            root,
            time,
            ed25519: hex::encode(owner.sign(&msg)),
            ml_dsa: hex::encode(owner.sign_pq(&msg, CONTEXT)),
            slh: hex::encode(strongest.sign_slh(&msg, CONTEXT)),
            slh_key,
        };
        // One that would not check out, such as with no registered ML-DSA key, is never saved.
        self.check_renewal(&renewal, &self.leaves(), &mut Vec::new())?;
        // Held from read to rewrite, so two programs never drop each other's renewal.
        let _lock = FileLock::acquire(&self.path)?;
        // A store behind the file would take another program's newer renewals for bad ones.
        if self.others_wrote()? {
            return Err(VathiDbError::Conflict);
        }
        let (mut keep, rejected) = self.sorted_lines()?;
        keep.extend(serde_json::to_string(&renewal).ok());
        // Lines from a newer copy or another database are set aside, never deleted.
        if !rejected.is_empty() {
            let mut old = self.read_text(&self.rejected_path())?;
            old.extend(rejected);
            replace(&*self.storage, &self.rejected_path(), &lines(&old))?;
        }
        replace(&*self.storage, &self.renewals_path(), &lines(&keep))?;
        Ok(renewal)
    }

    /// The renewals file's lines, split into those that check out and those that don't.
    fn sorted_lines(&self) -> Result<(Vec<String>, Vec<String>), VathiDbError> {
        let (leaves, mut slh) = (self.leaves(), Vec::new());
        let fits = |line: &String| {
            serde_json::from_str::<Renewal>(line)
                .ok()
                .is_some_and(|r| self.check_renewal(&r, &leaves, &mut slh).is_ok())
        };
        Ok(self
            .read_text(&self.renewals_path())?
            .into_iter()
            .partition(fits))
    }

    fn read_text(&self, path: &std::path::Path) -> Result<Vec<String>, VathiDbError> {
        if self.storage.size(path)?.is_none() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8(self.storage.read(path)?).map_err(|_| bad())?;
        Ok(text
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// `<database>.renewals.rejected`: lines `renew` set aside because they did not check out.
    pub fn rejected_path(&self) -> std::path::PathBuf {
        let mut name = self.renewals_path().into_os_string();
        name.push(".rejected");
        name.into()
    }

    /// Every renewal, each checked against the records and the owner's keys.
    pub fn renewals(&self) -> Result<Vec<Renewal>, VathiDbError> {
        let (leaves, mut slh) = (self.leaves(), Vec::new());
        let mut out: Vec<Renewal> = Vec::new();
        for line in self.read_text(&self.renewals_path())? {
            let r: Renewal = serde_json::from_str(&line).map_err(|_| bad())?;
            // A renewal another program made for records this store has not read yet.
            if let Err(e) = self.check_renewal(&r, &leaves, &mut slh) {
                return Err(match self.behind()? {
                    true => VathiDbError::Conflict,
                    false => e,
                });
            }
            // Renewals only cover more records over time, so lines out of order were moved.
            if out.last().is_some_and(|last| r.count < last.count) {
                return Err(bad());
            }
            out.push(r);
        }
        Ok(out)
    }

    /// `<database>.renewals`.
    pub fn renewals_path(&self) -> std::path::PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(".renewals");
        name.into()
    }

    /// The owner keys in force when the database held `count` records: a key rotation brings a
    /// new owner, whose predecessor can still vouch for its own records but for none after.
    pub(super) fn owners_at(&self, count: u64) -> Vec<(Identity, [u8; 32])> {
        let ends = self.epochs.iter().map(|e| (e.since, &e.keys));
        let mut start = 0;
        let mut out = Vec::new();
        for (end, keys) in ends.chain([(u64::MAX, &self.keys)]) {
            if (start..=end).contains(&count) {
                let owner = Identity::from_seed(&keys.owner_seed, keys.labels);
                let public = owner.public_key();
                out.push((owner, public));
            }
            start = end;
        }
        out
    }

    /// `slh` remembers each owner's SLH-DSA public key, slow to derive, for the rest of a call.
    fn check_renewal(
        &self,
        r: &Renewal,
        leaves: &[[u8; 32]],
        slh: &mut Vec<([u8; 32], String)>,
    ) -> Result<(), VathiDbError> {
        let covered = leaves.get(..r.count as usize).ok_or_else(bad)?;
        if hex::encode(merkle::root(covered)) != r.root {
            return Err(bad());
        }
        let msg = message(&self.salt, r.count, &r.root, r.time, &r.slh_key);
        let ed = decode_hex::<64>(&r.ed25519).ok_or_else(bad)?;
        let ml_dsa = decode_hex_vec(&r.ml_dsa).ok_or_else(bad)?;
        let owners = self.owners_at(r.count);
        let by_owner = owners.iter().find(|(_, owner)| {
            signing::verify(owner, &msg, &ed)
                && self
                    .pq
                    .iter()
                    .any(|k| &k.ed25519 == owner && pq::verify(&k.key, &msg, &ml_dsa, CONTEXT))
        });
        // The SLH-DSA key must come from that owner's seed, not from anyone else.
        let own_slh = by_owner.map(|(id, owner)| match slh.iter().find(|(k, _)| k == owner) {
            Some((_, key)) => key.clone(),
            None => {
                let key = hex::encode(id.at_level(Level::High).slh_public_key());
                slh.push((*owner, key.clone()));
                key
            }
        });
        let ok = own_slh.as_deref() == Some(r.slh_key.as_str())
            && decode_hex_vec(&r.slh_key)
                .zip(decode_hex_vec(&r.slh))
                .is_some_and(|(k, s)| {
                    k.len() == slh::public_key_len(Level::High)
                        && slh::verify(&k, &msg, &s, CONTEXT)
                });
        ok.then_some(()).ok_or_else(bad)
    }
}

fn lines(all: &[String]) -> Vec<u8> {
    (all.join("\n") + "\n").into_bytes()
}

fn bad() -> VathiDbError {
    VathiDbError::Renewal
}
