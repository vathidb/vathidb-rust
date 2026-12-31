//! Restore tester: proves the newest backup would actually restore, before it is ever needed.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use super::Worker;
use super::backup_files::{backups, database_of, read_backup};
use crate::VathiDbError;
use crate::store::{audit_bytes, audit_file};

/// Checks the newest backup's chain and signatures, that it is complete, and that it extends
/// the history of the backup of the same database before it and of the last one tested.
pub struct RestoreTester {
    dir: PathBuf,
    /// Record hashes of the last backup tested, per database file name.
    last: HashMap<String, Vec<[u8; 32]>>,
}

impl RestoreTester {
    /// Test the backups in the folder `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        RestoreTester {
            dir: dir.into(),
            last: HashMap::new(),
        }
    }
}

impl Worker for RestoreTester {
    fn name(&self) -> &'static str {
        "restore-test"
    }

    fn run(&mut self) -> Result<String, VathiDbError> {
        let all = backups(&self.dir)?;
        if all.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no backups to test").into());
        }
        // Each database in the folder has its newest backup tested, not only the newest of all.
        let mut names: Vec<String> = all.iter().map(|p| database_of(p)).collect();
        names.sort();
        names.dedup();
        let mut said = Vec::new();
        for name in names {
            let newest = all.iter().rev().find(|p| database_of(p) == name);
            if let Some(newest) = newest {
                said.push(self.test(&all, newest)?);
            }
        }
        Ok(format!("ok: {}", said.join("; ")))
    }
}

impl RestoreTester {
    /// Test one database's newest backup against its backup before and the last one tested.
    fn test(&mut self, all: &[PathBuf], newest: &Path) -> Result<String, VathiDbError> {
        let bytes = read_backup(newest)?;
        let audit = audit_bytes(&bytes)?;
        // A backup is a copy of a committed file; anything after the last commit means damage.
        if audit.committed_len != bytes.len() as u64 {
            return Err(VathiDbError::Corrupt(audit.committed_len));
        }
        let db = database_of(newest);
        let previous = all.iter().rev().skip(1).find(|p| database_of(p) == db);
        if let Some(older) = previous.and_then(|p| audit_file(p).ok()) {
            extends(&older.hashes, &audit.hashes)?;
            if let Some(why) = super::lineage::lost_since(&older, &audit) {
                return Err(VathiDbError::Findings(format!(
                    "{} is not a later copy than the backup before it: {why}",
                    newest.display()
                )));
            }
        }
        if let Some(older) = self.last.get(&db) {
            extends(older, &audit.hashes)?;
        }
        let count = audit.hashes.len();
        let renewals = super::lineage::renewals_beside(newest, &audit)?;
        self.last.insert(db, audit.hashes);
        let with = renewals.map_or(String::new(), |n| format!(" and {n} checked renewal(s)"));
        Ok(format!(
            "{} restores {count} verified records{with}",
            newest.display()
        ))
    }
}

/// The database file name a backup was made from: its name without the time and extension.
/// Fail unless `newer` holds every record of `older`, unchanged and in order.
fn extends(older: &[[u8; 32]], newer: &[[u8; 32]]) -> Result<(), VathiDbError> {
    if newer.len() < older.len() {
        return Err(VathiDbError::RolledBack {
            anchored: older.len() as u64,
            found: newer.len() as u64,
        });
    }
    match older.iter().zip(newer).position(|(a, b)| a != b) {
        Some(i) => Err(VathiDbError::HistoryMismatch(i as u64)),
        None => Ok(()),
    }
}
