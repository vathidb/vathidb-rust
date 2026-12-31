//! Publishing the database's state to a public transparency log (`witness::public_log`).

use std::fs;
use std::io::Write;
use std::path::Path;

use super::Store;
use super::lock::FileLock;
use super::storage::{create_fresh, temp_path};
use crate::VathiDbError;
use crate::merkle::verify_consistency;
use crate::signing::Identity;
use crate::witness::handover;
use crate::witness::note::{self, Known};
use crate::witness::public_log::{self, Head, encode_proof, entry, parse};

impl Store {
    /// Append the current signed checkpoint, with a consistency proof from the last one, to the
    /// public log in `dir`. Nothing is added if no record was written since. The new head.
    /// Fails if this database does not extend the log's last checkpoint.
    pub fn publish(&self, dir: &Path) -> Result<Head, VathiDbError> {
        // Two programs publishing at once would write the same entry.
        self.must_be_saved()?;
        // An unset variable in a script must not scatter log files into the current folder.
        if dir.as_os_str().is_empty() {
            return Err(VathiDbError::Findings(
                "give a folder for the public log".into(),
            ));
        }
        let _lock = FileLock::acquire(&self.path)?;
        // A store behind the file would see the log's newer checkpoint as another history.
        if self.behind()? {
            return Err(VathiDbError::Conflict);
        }
        fs::create_dir_all(dir)?;
        self.write_handovers(dir)?;
        let n = public_log::len(dir)?;
        let note_text = self.signed_checkpoint();
        let head = parse(&note_text)?;
        if n > 0 {
            // Extending a log no one else can check would only hide that it is broken.
            let origin = note::origin(&self.salt);
            let keys: Vec<String> = (self.owner_keys().iter())
                .map(|(o, until)| {
                    let vkey = note::vkey(&origin, note::ED25519, &o.public_key());
                    format!("{vkey}@{until}")
                })
                .collect();
            public_log::check(dir, &keys.iter().map(String::as_str).collect::<Vec<_>>())?;
            let prev = self.signed_note(&fs::read_to_string(entry(dir, n - 1, "checkpoint"))?)?;
            if prev == head {
                return Ok(head);
            }
            let other = || VathiDbError::Witness("the log holds another history".into());
            if prev.origin != head.origin || prev.count > head.count {
                return Err(other());
            }
            let proof = self.prove_append_only(prev.count)?;
            let old = (prev.count, &prev.root);
            if !verify_consistency(&proof, old, (head.count, &head.root)) {
                return Err(other());
            }
            write_public(&entry(dir, n, "proof"), &encode_proof(&proof.path))?;
        }
        // The checkpoint comes last: until it is there, the entry does not exist.
        write_public(&entry(dir, n, "checkpoint"), &note_text)?;
        Ok(head)
    }
}

impl Store {
    /// The checkpoint in `note_text`, signed by the owner of the key epoch its count falls in.
    fn signed_note(&self, note_text: &str) -> Result<Head, VathiDbError> {
        let origin = note::origin(&self.salt);
        let not_signed = || VathiDbError::Witness("the log's last checkpoint is not signed".into());
        for (owner, until) in self.owner_keys() {
            let known = Known {
                name: origin.clone(),
                kind: note::ED25519,
                key: owner.public_key(),
            };
            if let Ok(text) = note::verify(note_text, &[known]) {
                return parse(&text)
                    .ok()
                    .filter(|h| h.count <= until)
                    .ok_or_else(not_signed);
            }
        }
        Err(not_signed())
    }

    /// Each key epoch's owner, oldest first, with the newest count it may sign.
    fn owner_keys(&self) -> Vec<(Identity, u64)> {
        let ends = self.epochs.iter().map(|e| (&e.keys, e.since));
        ends.chain([(&self.keys, u64::MAX)])
            .map(|(keys, until)| (Identity::from_seed(&keys.owner_seed, keys.labels), until))
            .collect()
    }

    /// A handover to each newer owner key, signed by it, naming the key before and the count
    /// where it took over; one already written is left as it is.
    fn write_handovers(&self, dir: &Path) -> Result<(), VathiDbError> {
        let origin = note::origin(&self.salt);
        let owners = self.owner_keys();
        for (n, pair) in owners.windows(2).enumerate() {
            let [(old, since), (new, _)] = pair else {
                continue;
            };
            let file = handover::path(dir, n + 1);
            if fs::exists(&file)? {
                continue;
            }
            let text = handover::text(&origin, *since, &old.public_key());
            let line = note::line(
                &origin,
                note::ED25519,
                &new.public_key(),
                &new.sign(text.as_bytes()),
            );
            write_public(&file, &format!("{text}\n{line}"))?;
        }
        Ok(())
    }
}

/// Write a whole file or nothing, readable by others, as the folder is meant to be served.
fn write_public(path: &Path, text: &str) -> Result<(), VathiDbError> {
    let tmp = temp_path(path);
    let mut file = create_fresh(&tmp, 0o644)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(fs::rename(&tmp, path)?)
}
