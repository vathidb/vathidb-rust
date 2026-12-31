//! Keeping the rollback anchor in step with the records after each write.

use super::{Store, anchor};
use crate::VathiDbError;

impl Store {
    pub(super) fn update_anchor(&self) -> Result<(), VathiDbError> {
        match &self.anchor {
            Some(a) => {
                let now = anchor::State {
                    count: self.records.len() as u64,
                    head: self.head(),
                    settings: self.anchor_settings(),
                    root: self.merkle_root(),
                };
                let prove = |old: u64| Ok(self.prove_append_only(old)?.path);
                let (keys, labels) = (self.anchor_keys(), self.keys.labels);
                anchor::update(a.as_ref(), &self.salt, &keys, labels, now, &prove)
            }
            None => Ok(()),
        }
    }

    pub(super) fn anchor_settings(&self) -> anchor::Settings {
        anchor::Settings {
            signers: self.trusted.len() as u64,
            pq: self.pq.len() as u64,
            slh: self.slh.len() as u64,
            retired: Some(self.retired.len() as u64),
            grants: Some(self.grants.len() as u64),
            councils: Some(self.council.councils.len() as u64).filter(|&n| n > 0),
        }
    }

    /// The key (hex) this database signs its rollback anchors with now. A witness operator
    /// enrols it, so the witness takes this database's anchors from its owner alone.
    pub fn anchor_owner(&self) -> String {
        let keys = self.anchor_keys();
        super::anchor_owner::owner_public(keys[keys.len() - 1])
    }
}
