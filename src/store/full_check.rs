//! A full audit: compare the checkpoint with what the records themselves give.

use super::Store;
use super::checkpoint::checkpoint_path;
use crate::VathiDbError;
use crate::merkle::Frontier;

/// What `Store::check_checkpoint` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointCheck {
    /// There is no checkpoint file.
    Missing,
    /// The checkpoint fits an older log, so open ignores it; the next checkpoint replaces it.
    Unused,
    /// The checkpoint can't be decrypted with this database's keys: damaged, or from another
    /// database. Open ignores it too.
    Unreadable,
    /// The checkpoint agrees with the first this many records.
    Matches(usize),
    /// The checkpoint disagrees with the records; the reason says where.
    Differs(String),
}

impl Store {
    /// Compare the checkpoint's document index and Merkle peaks with those the records give.
    /// Open with `Store::options().full_verify(true)` first, so every record was verified and
    /// the document index was built from the records rather than restored from the checkpoint.
    pub fn check_checkpoint(&self) -> Result<CheckpointCheck, VathiDbError> {
        if self.storage.size(&checkpoint_path(&self.path))?.is_none() {
            return Ok(CheckpointCheck::Missing);
        }
        let bytes = self.storage.read(&self.path)?;
        let Some(body) = self.read_checkpoint(&bytes) else {
            return Ok(match self.checkpoint_opens() {
                true => CheckpointCheck::Unused,
                false => CheckpointCheck::Unreadable,
            });
        };
        let n = body.records;
        let ops: Vec<_> = self
            .docs
            .ops()
            .into_iter()
            .filter(|op| (op.0 as usize) < n)
            .collect();
        if let Some(i) =
            (0..ops.len().max(body.docs.len())).find(|&i| ops.get(i) != body.docs.get(i))
        {
            let id = ops.get(i).or(body.docs.get(i)).map_or(0, |op| op.0);
            return Ok(CheckpointCheck::Differs(format!(
                "document index differs at record {id}"
            )));
        }
        let mut frontier = Frontier::default();
        for r in &self.records[..n] {
            frontier.push(&r.hash());
        }
        let peaks: Vec<String> = frontier.peaks().iter().map(hex::encode).collect();
        if body.peaks != peaks {
            return Ok(CheckpointCheck::Differs("Merkle peaks differ".into()));
        }
        // The keyring-mark search point open resumes from must name the newest mark before it.
        if let Some((searched, newest)) = &body.marks {
            let found = self.newest_mark_before(*searched)?;
            let found = found.map(|(g, h)| (g, hex::encode(h)));
            if *searched > self.records.len() || found != *newest {
                return Ok(CheckpointCheck::Differs("keyring mark differs".into()));
            }
        }
        Ok(CheckpointCheck::Matches(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::docs::op::{Action, DocOp};

    #[test]
    fn a_checkpoint_index_that_differs_from_the_records_is_reported() {
        let path = std::env::temp_dir().join(format!("vathidb-full-check-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let open = || {
            Store::options()
                .kdf(KdfParams::MINIMUM)
                .full_verify(true)
                .open(&path, b"Pooja-Gosika-pass-2026")
        };
        let mut s = open().unwrap();
        let pooja = s.owner_identity();
        s.insert(&pooja, "people", "pooja", b"Pooja").unwrap();
        s.put(&pooja, b"plain").unwrap();
        s.checkpoint().unwrap();
        let mut s = open().unwrap();
        assert_eq!(s.check_checkpoint().unwrap(), CheckpointCheck::Matches(2));
        let op = DocOp {
            action: Action::Put,
            collection: "people",
            key: "pooja-r2",
            body: &[],
        };
        s.docs_mut().apply(1, &op).unwrap();
        assert_eq!(
            s.check_checkpoint().unwrap(),
            CheckpointCheck::Differs("document index differs at record 1".into())
        );
        let _ = std::fs::remove_file(checkpoint_path(&path));
    }
}
