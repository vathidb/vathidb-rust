//! Signer watcher: knows who may write, and notices any change to who did.

use std::path::PathBuf;

use super::Worker;
use crate::VathiDbError;
use crate::store::{Signer, audit_file};

/// Tracks every trusted signer's keys and record count between checks, without the password.
/// Reports a signer missing from an allow-list, a signer that disappeared, a replaced
/// post-quantum key, or a signer whose record count went down.
pub struct SignerWatch {
    db: PathBuf,
    allowed: Option<Vec<[u8; 32]>>,
    last: Option<Vec<Signer>>,
    memory: Option<PathBuf>,
}

impl SignerWatch {
    /// Watch the signers of the database at `db`.
    pub fn new(db: impl Into<PathBuf>) -> Self {
        SignerWatch {
            db: db.into(),
            allowed: None,
            last: None,
            memory: None,
        }
    }

    /// Keep what each pass saw in the file at `path`, so separate runs compare with each other.
    pub fn remember(mut self, path: impl Into<PathBuf>) -> Self {
        self.memory = Some(path.into());
        self
    }

    /// Only these Ed25519 public keys may be trusted signers; any other is a problem.
    pub fn allow(mut self, keys: Vec<[u8; 32]>) -> Self {
        self.allowed = Some(keys);
        self
    }

    fn problems(&self, now: &[Signer]) -> Vec<String> {
        let mut found = Vec::new();
        if let Some(allowed) = &self.allowed {
            // A retired signer can no longer sign, so it may come off the list.
            for s in now
                .iter()
                .filter(|s| !s.retired && !allowed.contains(&s.key))
            {
                found.push(format!(
                    "signer {} is not on the allow-list",
                    key_text(&s.key)
                ));
            }
        }
        for old in self.last.iter().flatten() {
            let Some(new) = now.iter().find(|s| s.key == old.key) else {
                found.push(format!("signer {} disappeared", key_text(&old.key)));
                continue;
            };
            // A level only goes up, and open refuses anything else, so a stronger key is news.
            let upgraded = new.level > old.level;
            if replaced(old.pq, new.pq) && !upgraded {
                found.push(format!(
                    "signer {} has a different ML-DSA key",
                    key_text(&old.key)
                ));
            }
            if replaced(old.slh, new.slh) && !upgraded {
                found.push(format!(
                    "signer {} has a different SLH-DSA key",
                    key_text(&old.key)
                ));
            }
            // Retiring a stolen key is final: a retirement that goes or moves was edited out.
            if old.retired && !new.retired {
                found.push(format!(
                    "signer {} is no longer retired",
                    key_text(&old.key)
                ));
            } else if old.retired_until.is_some() && new.retired_until != old.retired_until {
                found.push(format!("signer {}'s retirement moved", key_text(&old.key)));
            }
            if new.records < old.records {
                found.push(format!("signer {} lost records", key_text(&old.key)));
            }
        }
        found
    }

    fn changes(&self, now: &[Signer]) -> Vec<String> {
        let Some(last) = &self.last else {
            return Vec::new();
        };
        now.iter()
            .filter_map(|s| match last.iter().find(|o| o.key == s.key) {
                None => Some(format!("new signer {}", key_text(&s.key))),
                Some(o) if s.retired && !o.retired => Some(format!("{} retired", key_text(&s.key))),
                Some(o) if s.level > o.level => {
                    Some(format!("{} moved to a higher level", key_text(&s.key)))
                }
                Some(o) if s.records > o.records => Some(format!(
                    "{} +{} record(s)",
                    key_text(&s.key),
                    s.records - o.records
                )),
                Some(_) => None,
            })
            .collect()
    }
}

impl Worker for SignerWatch {
    fn name(&self) -> &'static str {
        "signers"
    }

    fn run(&mut self) -> Result<String, VathiDbError> {
        let now = audit_file(&self.db)?.signers;
        if let (None, Some(path)) = (&self.last, &self.memory) {
            self.last = super::memory::recall(path)?;
        }
        let problems = self.problems(&now);
        if !problems.is_empty() {
            return Err(VathiDbError::Findings(problems.join("; ")));
        }
        let changes = self.changes(&now);
        let mut msg = format!("ok: {} signer(s)", now.len());
        if !changes.is_empty() {
            msg = format!("{msg}; {}", changes.join(", "));
        }
        if let Some(path) = &self.memory {
            super::memory::remember(path, &now)?;
        }
        self.last = Some(now);
        Ok(msg)
    }
}

/// A key that was set before and now differs or is gone; adding a first key is allowed.
fn replaced(old: Option<[u8; 32]>, new: Option<[u8; 32]>) -> bool {
    old.is_some() && old != new
}

/// The first 8 hex digits of a key, enough to tell signers apart in a report.
/// A signer's whole key, as an allow-list file takes it.
fn key_text(key: &[u8; 32]) -> String {
    hex::encode(key)
}
