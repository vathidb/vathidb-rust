//! Key keeper: makes sure the database can always be unlocked, and only by its owner.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use super::Worker;
use crate::crypto::KeyService;
use crate::store::{SlotKind, audit_file, database_salt};
use crate::{KdfParams, KeyFile, VathiDbError};
use sha2::Digest;

/// How long one pass waits for the key service.
const SERVICE_WAIT: Duration = Duration::from_secs(5);

/// Checks for a recovery key, Argon2id settings below a minimum, and a key file that is
/// missing, unreadable, readable by others, or kept next to the database. No password needed.
pub struct KeyKeeper {
    db: PathBuf,
    key_file: Option<PathBuf>,
    service: Option<Arc<dyn KeyService + Send + Sync>>,
    /// A question to the service that is still unanswered.
    pending: Option<Receiver<Result<(), String>>>,
    min_kdf: KdfParams,
    /// Each slot as last seen, so a slot replaced by one of the same kind (a new password or
    /// recovery key) or with other settings is noticed too.
    last_slots: Option<Vec<SeenSlot>>,
    memory: Option<PathBuf>,
}

impl KeyKeeper {
    /// Watch the keys of the database at `db`.
    pub fn new(db: impl Into<PathBuf>) -> Self {
        KeyKeeper {
            db: db.into(),
            key_file: None,
            service: None,
            pending: None,
            min_kdf: KdfParams::default(),
            last_slots: None,
            memory: None,
        }
    }

    /// Keep the key slots each pass saw in the file at `path`, so separate runs compare.
    pub fn remember(mut self, path: impl Into<PathBuf>) -> Self {
        self.memory = Some(path.into());
        self
    }

    /// Also check the key file at `path`.
    pub fn key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.key_file = Some(path.into());
        self
    }

    /// Check that `service`, used instead of a key file, answers for this database.
    pub fn key_service(mut self, service: impl KeyService + Send + Sync + 'static) -> Self {
        self.service = Some(Arc::new(service));
        self
    }

    /// The weakest Argon2id memory setting accepted; the default settings unless changed.
    pub fn min_kdf(mut self, kdf: KdfParams) -> Self {
        self.min_kdf = kdf;
        self
    }

    /// Ask the service on another thread, so one that never answers can't hold up a stop.
    /// A question still unanswered is waited for again on the next pass, not asked twice.
    fn service_problem(&mut self) -> Option<String> {
        let service = self.service.clone()?;
        let rx = self.pending.take().unwrap_or_else(|| {
            let (tx, rx) = mpsc::channel();
            let db = self.db.clone();
            thread::spawn(move || {
                let key = database_salt(&db)
                    .and_then(|salt| KeyFile::from_service(service.as_ref(), &salt));
                let _ = tx.send(key.map(drop).map_err(|e| e.to_string()));
            });
            rx
        });
        match rx.recv_timeout(SERVICE_WAIT) {
            Ok(answer) => answer.err(),
            Err(RecvTimeoutError::Timeout) => {
                self.pending = Some(rx);
                Some(format!(
                    "the key service has not answered after {} s",
                    SERVICE_WAIT.as_secs()
                ))
            }
            Err(RecvTimeoutError::Disconnected) => Some("the key service check stopped".into()),
        }
    }

    fn key_file_problems(&mut self, uses_key_file: bool, found: &mut Vec<String>) {
        if let Some(problem) = self.service_problem() {
            found.push(problem);
        }
        let Some(path) = &self.key_file else {
            if uses_key_file && self.service.is_none() {
                found.push("needs a key file, but none is being checked".into());
            }
            return;
        };
        if let Err(e) = KeyFile::load(path) {
            return found.push(format!("key file {}: {e}", path.display()));
        }
        if super::health::loose_mode_of(path).is_some() {
            found.push("key file is readable by other users".into());
        }
        if same_folder(path, &self.db) {
            found.push("key file is next to the database, so one stolen folder has both".into());
        }
    }
}

impl Worker for KeyKeeper {
    fn name(&self) -> &'static str {
        "keys"
    }

    fn run(&mut self) -> Result<String, VathiDbError> {
        let audit = audit_file(&self.db)?;
        let slots = &audit.slots;
        let kinds: Vec<SlotKind> = slots.iter().map(|s| s.kind).collect();
        let mut found = Vec::new();
        if !kinds.contains(&SlotKind::Recovery) {
            found.push("no recovery key, so a lost password loses the data".into());
        }
        let min = &self.min_kdf;
        let weak = |k: &KdfParams| {
            k.memory_kib < min.memory_kib
                || k.iterations < min.iterations
                || k.parallelism < min.parallelism
        };
        // A file from before key slots keeps one set of settings for its password.
        let own = audit.kdf.as_ref().filter(|k| weak(k));
        if slots.iter().filter_map(|s| s.kdf.as_ref()).any(weak) || own.is_some() {
            found.push("password uses Argon2id settings below the minimum".into());
        }
        self.key_file_problems(kinds.contains(&SlotKind::PasswordAndKeyFile), &mut found);
        // Slots are compared before any problem is reported, so a change is never hidden.
        let now: Vec<_> = slots.iter().map(SeenSlot::of).collect::<Result<_, _>>()?;
        if let (None, Some(path)) = (&self.last_slots, &self.memory) {
            self.last_slots = super::memory::recall(path)?;
        }
        let changed = self.last_slots.as_ref().is_some_and(|old| {
            old.len() != now.len() || old.iter().zip(&now).any(|(o, n)| !o.same(n))
        });
        if let Some(path) = &self.memory {
            super::memory::remember(path, &now)?;
        }
        self.last_slots = Some(now);
        if changed && !found.is_empty() {
            found.push("key slots changed".into());
        }
        if !found.is_empty() {
            return Err(VathiDbError::Findings(found.join("; ")));
        }
        let note = if changed { ", key slots changed" } else { "" };
        Ok(format!(
            "ok: {} key slot(s), recovery key present{note}",
            slots.len()
        ))
    }
}

fn same_folder(a: &Path, b: &Path) -> bool {
    let dir = |p: &Path| {
        p.canonicalize()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
    };
    dir(a).is_some() && dir(a) == dir(b)
}

/// A slot as the keeper remembers it. Older memory files hold only kind, salt and wrapped.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SeenSlot(SlotKind, String, String, #[serde(default)] Option<String>);

impl SeenSlot {
    fn of(s: &crate::store::KeySlot) -> Result<Self, VathiDbError> {
        let whole = hex::encode(sha2::Sha256::digest(serde_json::to_vec(s)?));
        Ok(SeenSlot(
            s.kind,
            s.salt.clone(),
            s.wrapped.clone(),
            Some(whole),
        ))
    }

    /// Whole slots are compared, settings included, when the earlier pass kept them.
    fn same(&self, now: &SeenSlot) -> bool {
        (self.0, &self.1, &self.2) == (now.0, &now.1, &now.2)
            && (self.3.is_none() || self.3 == now.3)
    }
}
