//! A store whose reads and admin actions go to a signed access log first.

use std::path::Path;

use zeroize::Zeroizing;

use super::Store;
use crate::access::{Event, KEY_EPOCH, LogHead, Writer, verify_access_log_epochs};
use crate::crypto::{self, Key, RecoveryKey};
use crate::query::{Hit, Query, Row};
use crate::signing::{Identity, Level};
use crate::{VathiDbError, encoding::decode_hex_vec};

/// Borrows a store and logs every read and admin action before doing it. If the log can't be
/// written, the action is refused.
pub struct Audited<'a> {
    store: &'a mut Store,
    log: Writer,
    /// Each key epoch's owner and log key, oldest first; the newest signs and seals new lines.
    epochs: Vec<(Identity, Key)>,
}

impl Store {
    /// Log reads and admin actions to the signed access log at `path`; logs an `open` first.
    /// Fails with `AccessLogTampered` if the existing log does not verify. Several sessions may
    /// log to one file; a last line that a crash cut short is dropped.
    pub fn audited(&mut self, path: impl AsRef<Path>) -> Result<Audited<'_>, VathiDbError> {
        // Save a new database first, so the log is never signed with keys no file holds.
        if self.disk == super::on_disk::OnDisk::NONE {
            self.write_change(Vec::new())?;
        }
        let epochs = self.access_log_epochs()?;
        let signers = epochs.iter().map(|(s, _)| s.public()).collect();
        let log = match Writer::open(path.as_ref(), signers, &epochs[epochs.len() - 1].1) {
            // A later owner's lines this store can't know: another program rotated the keys.
            Err(VathiDbError::AccessLogTampered(_)) if self.behind()? => {
                return Err(VathiDbError::Conflict);
            }
            log => log?,
        };
        let newest = epochs.len() - 1;
        crate::access::epoch_mark::check(path.as_ref(), &epochs[newest].1, newest, log.reached())?;
        let mut audited = Audited {
            store: self,
            log,
            epochs,
        };
        if audited.log.behind() {
            audited.log(KEY_EPOCH, "")?;
            audited.mark_epoch()?;
        }
        audited.log("open", "")?;
        Ok(audited)
    }

    /// Each key epoch's owner, oldest first, as the access log's lines are signed: give these to
    /// `verify_access_log_epochs`. Kept valid across key rotations and level upgrades.
    pub fn access_log_signers(&self) -> Result<Vec<crate::signing::PublicSigner>, VathiDbError> {
        Ok(self
            .access_log_epochs()?
            .iter()
            .map(|(s, _)| s.public())
            .collect())
    }

    /// Each epoch's owner, at the level of that owner's first key, with the epoch's log key.
    fn access_log_epochs(&self) -> Result<Vec<(Identity, Key)>, VathiDbError> {
        let view = self.view();
        let all = view.epochs.iter().map(|e| &**e.keys).chain([view.keys]);
        all.map(|keys| {
            let signer = Identity::from_seed(&keys.owner_seed, keys.labels);
            // Sign at the level of that owner's key, so a later upgrade keeps the log valid.
            let pq = self.pq.iter().find(|k| k.ed25519 == signer.public_key());
            let signer = match pq.and_then(|k| Level::of_ml_dsa_key(&k.key)) {
                Some(level) => signer.at_level(level),
                None => signer,
            };
            Ok((
                signer,
                keys.enc.subkey(&keys.labels.label("v1 access log"))?,
            ))
        })
        .collect()
    }
}

impl Audited<'_> {
    fn log(&mut self, action: &str, detail: &str) -> Result<(), VathiDbError> {
        let (signer, key) = self.epochs.last().ok_or(VathiDbError::Encrypt)?;
        let added = self.log.append(signer, action, |seq| {
            // Padded, so a line's size doesn't give the length of what was read.
            let padded = crate::crypto::padding::pad(detail.as_bytes());
            let sealed = crypto::encrypt(key, &padded, &seq.to_le_bytes())?;
            Ok(hex::encode(sealed))
        });
        match added {
            // Lines by keys another program rotated to, which this store has not read yet.
            Err(VathiDbError::AccessLogTampered(_)) if self.store.behind()? => {
                Err(VathiDbError::Conflict)
            }
            other => other,
        }
    }

    /// `Store::get`, logged.
    pub fn get(&mut self, id: u64) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        self.log("get", &id.to_string())?;
        self.store.get(id)
    }

    /// `Store::get_doc`, logged.
    pub fn get_doc(
        &mut self,
        collection: &str,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        self.log("get_doc", &format!("{collection}/{key}"))?;
        self.store.get_doc(collection, key)
    }

    /// `Store::find`, logged.
    pub fn find(&mut self, query: &Query) -> Result<Vec<Row>, VathiDbError> {
        self.log("find", &format!("{query:?}"))?;
        self.store.find(query)
    }

    /// `Store::sql`, logged.
    pub fn sql(&mut self, text: &str) -> Result<Vec<Row>, VathiDbError> {
        self.log("sql", text)?;
        self.store.sql(text)
    }

    /// `Store::search`, logged.
    pub fn search(
        &mut self,
        collection: &str,
        path: &str,
        text: &str,
        limit: usize,
    ) -> Result<Vec<Hit>, VathiDbError> {
        self.log("search", &format!("{collection}.{path}: {text}"))?;
        self.store.search(collection, path, text, limit)
    }

    /// `Store::change_password`, logged.
    pub fn change_password(&mut self, new_password: &[u8]) -> Result<(), VathiDbError> {
        self.log("change_password", "")?;
        self.store.change_password(new_password)
    }

    /// `Store::add_recovery_key`, logged.
    pub fn add_recovery_key(&mut self) -> Result<RecoveryKey, VathiDbError> {
        self.log("add_recovery_key", "")?;
        self.store.add_recovery_key()
    }

    /// `Store::rotate_keys`, logged; later lines are signed and sealed with the new keys.
    pub fn rotate_keys(&mut self, password: &[u8]) -> Result<Option<RecoveryKey>, VathiDbError> {
        self.log("rotate_keys", "")?;
        let rotated = self.store.rotate_keys(password);
        self.follow_rotation()?;
        rotated
    }

    /// `Store::rotate_keys_with_key_file`, logged, as `rotate_keys`.
    pub fn rotate_keys_with_key_file(
        &mut self,
        password: &[u8],
        key_file: &crate::crypto::KeyFile,
    ) -> Result<Option<RecoveryKey>, VathiDbError> {
        self.log("rotate_keys", "")?;
        let rotated = self.store.rotate_keys_with_key_file(password, key_file);
        self.follow_rotation()?;
        rotated
    }

    /// After a rotation is in force, even one reported failed, move to the new owner at once.
    fn follow_rotation(&mut self) -> Result<(), VathiDbError> {
        let epochs = self.store.access_log_epochs()?;
        if epochs.len() == self.epochs.len() {
            return Ok(());
        }
        self.log
            .set_signers(epochs.iter().map(|(s, _)| s.public()).collect());
        self.epochs = epochs;
        self.log(KEY_EPOCH, "")?;
        self.mark_epoch()
    }

    /// Seal beside the log, with the newest keys, that it reached the newest epoch.
    fn mark_epoch(&self) -> Result<(), VathiDbError> {
        let (epoch, count) = self.log.reached();
        let (_, key) = self.epochs.last().ok_or(VathiDbError::Encrypt)?;
        crate::access::epoch_mark::save(self.log.path(), key, epoch, count)
    }

    /// `Store::retire_signer`, logged.
    pub fn retire_signer(&mut self, public_key: &[u8; 32]) -> Result<(), VathiDbError> {
        self.log("retire_signer", &hex::encode(public_key))?;
        self.store.retire_signer(public_key)
    }

    /// `Store::trust`, logged.
    pub fn trust(&mut self, signer: &crate::signing::PublicSigner) -> Result<(), VathiDbError> {
        self.log("trust", &hex::encode(signer.ed25519))?;
        self.store.trust(signer)
    }

    /// `Store::trust_raised`, logged.
    pub fn trust_raised(&mut self, raise: &super::KeyRaise) -> Result<(), VathiDbError> {
        self.log("trust_raised", &hex::encode(raise.ed25519))?;
        self.store.trust_raised(raise)
    }

    /// `Store::upgrade_signer`, logged.
    pub fn upgrade_signer(&mut self, signer: &Identity) -> Result<(), VathiDbError> {
        self.log("upgrade_signer", &hex::encode(signer.public_key()))?;
        self.store.upgrade_signer(signer)
    }

    /// `Store::add_slh_key`, logged.
    pub fn add_slh_key(&mut self, ed25519: &[u8; 32], key: &[u8]) -> Result<(), VathiDbError> {
        self.log("add_slh_key", &hex::encode(ed25519))?;
        self.store.add_slh_key(ed25519, key)
    }

    /// `Store::add_member`, logged.
    pub fn add_member(&mut self, member: &crypto::MemberPublicKey) -> Result<(), VathiDbError> {
        self.log("add_member", &member.to_text())?;
        self.store.add_member(member)
    }

    /// `Store::remove_members`, logged.
    pub fn remove_members(&mut self) -> Result<(), VathiDbError> {
        self.log("remove_members", "")?;
        self.store.remove_members()
    }

    /// `Store::use_key_file`, logged.
    pub fn use_key_file(
        &mut self,
        password: &[u8],
        key_file: &crypto::KeyFile,
    ) -> Result<(), VathiDbError> {
        self.log("use_key_file", "")?;
        self.store.use_key_file(password, key_file)
    }

    /// `Store::stop_using_key_file`, logged.
    pub fn stop_using_key_file(&mut self, password: &[u8]) -> Result<(), VathiDbError> {
        self.log("stop_using_key_file", "")?;
        self.store.stop_using_key_file(password)
    }

    /// `Store::grant`, logged.
    pub fn grant(&mut self, signer: &[u8; 32], collections: &[&str]) -> Result<(), VathiDbError> {
        let detail = format!("{} {collections:?}", hex::encode(signer));
        self.log("grant", &detail)?;
        self.store.grant(signer, collections)
    }

    /// Verify the whole log, then return each line with its detail decrypted.
    pub fn read_log(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<(Vec<(Event, String)>, LogHead), VathiDbError> {
        let signers: Vec<_> = self.epochs.iter().map(|(s, _)| s.public()).collect();
        let (events, head) = verify_access_log_epochs(path.as_ref(), &signers)?;
        let lines = events
            .into_iter()
            .map(|(e, at)| {
                let sealed = decode_hex_vec(&e.detail).ok_or(VathiDbError::Decrypt)?;
                let plain = crypto::decrypt(&self.epochs[at].1, &sealed, &e.seq.to_le_bytes())?;
                Ok((e, String::from_utf8_lossy(unpadded(&plain)).into_owned()))
            })
            .collect::<Result<_, VathiDbError>>()?;
        Ok((lines, head))
    }
}

/// A detail without its padding. Lines written before details were padded are text whose
/// length is not a padded size, and are returned as they are.
fn unpadded(plain: &[u8]) -> &[u8] {
    use crate::crypto::padding::{data_len, padded_len};
    match data_len(plain) {
        Some(n) if padded_len(n) == plain.len() => &plain[..n],
        _ => plain,
    }
}
