//! Re-checks a database file in the background and catches tampering, without the password.

use std::path::PathBuf;

use super::Worker;
use crate::VathiDbError;
use crate::store::{Audit, audit_file};

/// Verifies the hash chain and every signature, and that history only ever grows: a record it
/// saw before must never change or disappear, and no new signer may appear unannounced.
pub struct Verifier {
    path: PathBuf,
    seen: Vec<[u8; 32]>,
    signers: Option<Vec<[u8; 32]>>,
    /// The last check's audit, without its record hashes, which `seen` holds.
    last: Option<Audit>,
}

impl Verifier {
    /// A verifier for the database at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Verifier {
            path: path.into(),
            seen: Vec::new(),
            signers: None,
            last: None,
        }
    }
}

impl Worker for Verifier {
    fn name(&self) -> &'static str {
        "verifier"
    }

    fn run(&mut self) -> Result<String, VathiDbError> {
        let audit = audit_file(&self.path)?;
        let keys: Vec<[u8; 32]> = audit.signers.iter().map(|s| s.key).collect();
        if audit.hashes.len() < self.seen.len() {
            return Err(VathiDbError::RolledBack {
                anchored: self.seen.len() as u64,
                found: audit.hashes.len() as u64,
            });
        }
        if let Some(i) = self
            .seen
            .iter()
            .zip(&audit.hashes)
            .position(|(a, b)| a != b)
        {
            return Err(VathiDbError::HistoryMismatch(i as u64));
        }
        // Signers are only ever added, so every signer seen before must still be there, in order.
        if let Some(before) = &self.signers
            && !keys.starts_with(before)
        {
            let gone: Vec<String> = before
                .iter()
                .filter(|k| !keys.contains(k))
                .map(hex::encode)
                .collect();
            let what = match gone.is_empty() {
                true => "the signers are listed in another order".to_owned(),
                false => format!("signer(s) {} disappeared", gone.join(", ")),
            };
            return Err(VathiDbError::Findings(format!(
                "{what}; was an older copy put back?"
            )));
        }
        // Rotations, retirements and grants only grow, and keys change only by going up a level.
        if let Some(why) = self
            .last
            .as_ref()
            .and_then(|l| super::lineage::lost_since(l, &audit))
        {
            return Err(VathiDbError::Findings(format!(
                "{why}; was an older copy put back, or the file edited?"
            )));
        }
        let new_signers = self.signers.as_ref().map_or(0, |b| keys.len() - b.len());
        let new_records = audit.hashes.len() - self.seen.len();
        super::lineage::renewals_beside(&self.path, &audit)?;
        let mut audit = audit;
        self.seen = std::mem::take(&mut audit.hashes);
        self.signers = Some(keys);
        self.last = Some(audit);
        let mut msg = format!(
            "ok: {} records verified, {new_records} new",
            self.seen.len()
        );
        if new_signers > 0 {
            msg.push_str(&format!(", {new_signers} new signer(s) added"));
        }
        Ok(msg)
    }
}
