//! Backup clerk: copies the encrypted database into a backup folder and keeps the newest few.

use crate::store::read_regular;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use super::Worker;
use super::backup_files::{
    SIDE_FILES, backups, database_of, name_text, now_millis, of_another_database, read_backup,
    remove_backup, remove_stale_temp_files, same_name_finding, side_file, stamp,
};
use crate::VathiDbError;
use crate::store::lock::FileLock;
use crate::store::{Audit, KeySlot, RealDisk, audit_bytes, replace};

/// A backup's path, bytes and audit; no audit when it matches the database byte for byte.
type Newest = (PathBuf, Vec<u8>, Option<Audit>);

/// Backup files end with this, so the clerk never touches anything else in the folder.
pub const BACKUP_EXT: &str = "vathidb-backup";
const DEFAULT_KEEP: usize = 7;

/// Copies the database only after it verifies, skips unchanged copies, and prunes old ones.
/// Backups are the encrypted file itself, so no password is needed and none is exposed.
pub struct Backup {
    db: PathBuf,
    dir: PathBuf,
    keep: usize,
    /// SHA-256 of the last copied file, so any change (records, key slots, signers) is backed up.
    last_copy: Option<[u8; 32]>,
    /// The last backup saved, so a pruning that failed is tried again on the next pass.
    last_saved: Option<PathBuf>,
    /// Each backup's key slots by its size and time, so an unchanged backup is audited once.
    slots_seen: SlotCache,
}

/// A backup's size, time and key slots (none if it failed the keyless check).
type SlotCache =
    std::cell::RefCell<std::collections::HashMap<PathBuf, (u64, SystemTime, Option<Vec<KeySlot>>)>>;

impl Backup {
    /// Back up the database at `db` into the folder `dir`.
    pub fn new(db: impl Into<PathBuf>, dir: impl Into<PathBuf>) -> Self {
        Backup {
            db: db.into(),
            dir: dir.into(),
            keep: DEFAULT_KEEP,
            last_copy: None,
            last_saved: None,
            slots_seen: Default::default(),
        }
    }

    /// How many backups to keep; at least one.
    pub fn keep(mut self, n: usize) -> Self {
        self.keep = n.max(1);
        self
    }

    /// Saves under a name no other backup has: on a clash it waits for the next millisecond,
    /// so a name is never reused and never dated ahead of the clock. The copy carries the
    /// database's time from before it was read, and its side files beside it.
    fn save(&self, bytes: &[u8], read_at: SystemTime) -> Result<PathBuf, VathiDbError> {
        fs::create_dir_all(&self.dir)?;
        let name = name_text(self.db.file_name().unwrap_or_default());
        let mut tries = 0;
        let path = loop {
            let now = now_millis();
            // Before 1970 the time is always 0, so every try would find the same name taken.
            if now == 0 {
                return Err(VathiDbError::Findings("the clock is before 1970".into()));
            }
            let path = (self.dir).join(format!("{name}.{now:015}.{BACKUP_EXT}"));
            if !fs::exists(&path)? {
                break path;
            }
            tries += 1;
            if tries > 1000 {
                let why = format!("no free backup name in {}", self.dir.display());
                return Err(VathiDbError::Findings(why));
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        for ext in SIDE_FILES {
            match read_regular(side_file(&self.db, ext)) {
                Ok(r) => replace(&RealDisk, &side_file(&path, ext), &r)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        replace(&RealDisk, &path, bytes)?;
        fs::File::options()
            .write(true)
            .open(&path)?
            .set_modified(read_at)?;
        Ok(path)
    }

    /// This database's newest backup that passes the keyless check, with its bytes and audit (none
    /// when it is the database byte for byte); a damaged one never hides the others.
    fn newest_intact(&self, now: &[u8; 32]) -> Result<Option<Newest>, VathiDbError> {
        let name = name_text(self.db.file_name().unwrap_or_default());
        for path in backups(&self.dir)?.into_iter().rev() {
            if database_of(&path) != name {
                continue;
            }
            if of_another_database(&self.db, &path) {
                return Err(VathiDbError::Findings(same_name_finding(&path)));
            }
            let bytes = read_backup(&path)?;
            // A copy that is the database byte for byte needs no second audit.
            if <[u8; 32]>::from(Sha256::digest(&bytes)) == *now {
                return Ok(Some((path, bytes, None)));
            }
            if let Ok(audit) = audit_bytes(&bytes) {
                return Ok(Some((path, bytes, Some(audit))));
            }
        }
        Ok(None)
    }

    /// Refuses a copy older than the newest intact backup: fewer or changed records, or fewer
    /// rotations, retirements, grants or signers, as those lists only grow, or a retirement moved.
    /// True if the slots changed.
    fn check_not_rolled_back(
        &self,
        now: &Audit,
        newest: Option<&Newest>,
    ) -> Result<bool, VathiDbError> {
        let Some((path, _, Some(old))) = newest else {
            return Ok(false);
        };
        let records = match now.hashes.get(..old.hashes.len()) == Some(&old.hashes[..]) {
            true => None,
            false => Some(format!(
                "{} records there, {} now, or changed",
                old.hashes.len(),
                now.hashes.len()
            )),
        };
        match records.or_else(|| super::lineage::lost_since(old, now)) {
            None => Ok(old.slots != now.slots),
            Some(why) => Err(VathiDbError::Findings(format!(
                "the database does not extend its newest backup {} ({why}); was an older copy \
                 restored?",
                path.display()
            ))),
        }
    }

    /// Removes this database's oldest backups beyond `keep`, never the one just saved or a
    /// newer one another clerk saved meanwhile, and never another database's. While the key
    /// slots differ from the oldest backup's, the newest backup with those older slots stays
    /// too, so slots garbled, or put back to an old password's, pass after pass can't wear away
    /// every backup the password still opens; the report names it, for removal by hand.
    fn prune(&self, saved: &Path, slots: &[KeySlot]) -> Result<String, VathiDbError> {
        let db = database_of(saved);
        let mut others: Vec<PathBuf> = backups(&self.dir)?
            .into_iter()
            .filter(|p| p != saved && database_of(p) == db && stamp(p) < stamp(saved))
            .collect();
        let held = super::backup_files::established(&others, slots, &|p| self.slots_of(p));
        if let Some(keep) = &held {
            others.retain(|p| p != keep);
        }
        let extra = (others.len() + 1).saturating_sub(self.keep);
        for old in &others[..extra] {
            remove_backup(old)?;
        }
        remove_stale_temp_files(&self.dir, &db)?;
        let mut said = format!("{extra} old removed");
        if let Some(keep) = held {
            said.push_str(&format!(
                "; {} is kept as its key slots differ: remove it by hand once the current \
                 password works",
                keep.display()
            ));
        }
        Ok(said)
    }
}

impl Worker for Backup {
    fn name(&self) -> &'static str {
        "backup"
    }

    fn run(&mut self) -> Result<String, VathiDbError> {
        // Checked before the folder is touched; read again once the folder is this clerk's.
        read_committed(&self.db)?;
        // One clerk at a time per folder, so two never prune each other's new backups.
        fs::create_dir_all(&self.dir)?;
        let clerk = self.dir.join(".vathidb-clerk");
        let lock = FileLock::acquire(&clerk)?;
        let mut copy = || -> Result<String, VathiDbError> {
            let (read_at, bytes, audit) = read_committed(&self.db)?;
            backups(&self.dir)?; // Refuses a folder holding a backup dated in the future.
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            let newest = self.newest_intact(&digest)?;
            // A new clerk, such as each CLI run, remembers the newest backup from the folder.
            if let (None, Some((path, old, _))) = (self.last_copy, &newest)
                && <[u8; 32]>::from(Sha256::digest(old)) == digest
            {
                (self.last_copy, self.last_saved) = (Some(digest), Some(path.clone()));
            }
            // A backup that is gone, emptied or changed is saved again, even if nothing changed.
            let intact =
                |p: &&PathBuf| read_regular(p).is_ok_and(|b| Sha256::digest(&b)[..] == digest);
            let kept = self.last_saved.as_ref().filter(intact);
            // Side files such as renewals change without a write, and count as a change.
            let kept = kept.filter(|saved| same_side_files(&self.db, saved));
            if let (true, Some(saved)) = (self.last_copy == Some(digest), kept) {
                // Another clerk may have saved a newer copy since: this one must not be older.
                self.check_not_rolled_back(&audit, newest.as_ref())?;
                // A cut-off write changed the file's time but nothing committed: so is the copy.
                let copy = fs::File::options().write(true).open(saved)?;
                if copy.metadata()?.modified()? < read_at {
                    copy.set_modified(read_at)?;
                }
                return Ok(match self.prune(saved, &audit.slots)? {
                    s if s == "0 old removed" => "unchanged, no new backup".into(),
                    s => format!("unchanged, no new backup ({s})"),
                });
            }
            let slots_changed = self.check_not_rolled_back(&audit, newest.as_ref())?;
            let path = self.save(&bytes, read_at)?;
            self.last_copy = Some(digest);
            self.last_saved = Some(path.clone());
            // Changed slots may be a new password or garbage: keep every older backup this pass.
            if slots_changed {
                return Ok(format!(
                    "saved {}; the key slots changed (a new password or key, or a damaged file), \
                     so no old backup was removed",
                    path.display()
                ));
            }
            let pruned = self.prune(&path, &audit.slots)?;
            Ok(format!("saved {} ({pruned})", path.display()))
        };
        let result = copy();
        // The lock file goes once done; a clerk waiting on it locks a new one.
        let _ = fs::remove_file(self.dir.join(".vathidb-clerk.lock"));
        drop(lock);
        result
    }
}

impl Backup {
    /// A backup's key slots, audited again only once its size or time changes.
    fn slots_of(&self, p: &PathBuf) -> Option<Vec<KeySlot>> {
        let meta = fs::metadata(p).ok()?;
        let stamp = (meta.len(), meta.modified().ok()?);
        let mut seen = self.slots_seen.borrow_mut();
        if let Some((len, at, slots)) = seen.get(p)
            && (*len, *at) == stamp
        {
            return slots.clone();
        }
        let slots = read_regular(p)
            .ok()
            .and_then(|b| audit_bytes(&b).ok())
            .map(|a| a.slots);
        seen.insert(p.clone(), (stamp.0, stamp.1, slots.clone()));
        slots
    }
}

/// When the database was last changed, its bytes up to the last commit, and their audit; only a
/// regular file is read, so a pipe put at its path can't hang the clerk.
fn read_committed(db: &Path) -> Result<(SystemTime, Vec<u8>, Audit), VathiDbError> {
    let meta = fs::metadata(db)?;
    if !meta.is_file() {
        return Err(VathiDbError::Findings(format!(
            "{} is not a regular file",
            db.display()
        )));
    }
    let mut bytes = read_regular(db)?;
    let audit = audit_bytes(&bytes)?;
    bytes.truncate(audit.committed_len as usize);
    Ok((meta.modified()?, bytes, audit))
}

/// True if each side file beside `db` matches the one beside `backup`, or both are missing.
fn same_side_files(db: &Path, backup: &Path) -> bool {
    SIDE_FILES.iter().all(|ext| {
        read_regular(side_file(db, ext)).ok() == read_regular(side_file(backup, ext)).ok()
    })
}
