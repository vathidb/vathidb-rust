//! The store's side of k-of-n owner signing: set a council, take approvals, refuse the rest.

use zeroize::Zeroizing;

use super::Store;
use super::council::{Approval, Council, Member, View, action};
use super::entry::Entry;
use crate::VathiDbError;
use crate::crypto::{self, Keys};
use crate::signing::Identity;

/// Councils and approvals the store holds, and a rotation's root waiting for approval.
#[derive(Default)]
pub(super) struct Held {
    pub councils: Vec<Council>,
    pub approvals: Vec<Approval>,
    /// Approvals already in the file; later ones go with the next write.
    pub written: usize,
    /// The root a key rotation will use, so members can approve its owner key first.
    pub rotation: Option<Zeroizing<[u8; 32]>>,
    /// Admin list lengths the last passing check saw; unchanged lists need no new check.
    pub checked: Option<[usize; 6]>,
}

impl Store {
    /// The council in force, if k-of-n owner signing is on.
    pub fn council(&self) -> Option<&Council> {
        self.council.councils.last()
    }

    /// Require `k` of `members` to approve every later admin change, a new council included.
    pub fn set_council(&mut self, members: Vec<Member>, k: u32) -> Result<(), VathiDbError> {
        self.owner_only()?;
        let counts = [
            self.trusted.len(),
            self.retired.len(),
            self.grants.len(),
            self.epochs.len(),
        ]
        .map(|n| n as u64);
        let epochs = self.epoch_starts();
        let state = super::council_check::state_hash(&self.council_view(&epochs), counts);
        let c = Council {
            members,
            k,
            counts,
            state: state.ok_or(VathiDbError::Corrupt(0))?,
        };
        c.check_shape()?;
        let (saved, disk) = (self.council.councils.len(), self.disk);
        self.council.councils.push(c.clone());
        self.write_change(vec![c.entry()]).inspect_err(|_| {
            if self.disk == disk {
                self.council.councils.truncate(saved);
            }
        })
    }

    /// Hand in k members' signatures over the action a refused change named, then retry it.
    pub fn approve(&mut self, approval: Approval) -> Result<(), VathiDbError> {
        let no = || VathiDbError::InvalidQuery("no council is set, so nothing to approve".into());
        let c = self.council().ok_or_else(no)?;
        if !c.approves(&self.salt, &approval) {
            return Err(VathiDbError::ApprovalNeeded(approval.action));
        }
        if !self.council.approvals.contains(&approval) {
            self.council.approvals.push(approval);
        }
        Ok(())
    }

    /// The action to approve before `rotate_keys`; it names the new owner key the rotation uses.
    pub fn rotation_request(&mut self) -> Result<String, VathiDbError> {
        self.owner_only()?;
        let root = match self.council.rotation.take() {
            Some(r) => r,
            None => Zeroizing::new(crypto::random_bytes::<32>()),
        };
        let keys = Keys::from_root(&root, &self.salt, self.keys.labels)?;
        let owner = Identity::from_seed(&keys.owner_seed, self.keys.labels).public_key();
        self.council.rotation = Some(root);
        Ok(action::rotate(self.records.len() as u64, &owner))
    }

    /// The root a key rotation starts: the approved one if a council is in force.
    pub(super) fn rotation_root(&mut self) -> Zeroizing<[u8; 32]> {
        match self.council.rotation.take() {
            Some(r) => r,
            None => Zeroizing::new(crypto::random_bytes::<32>()),
        }
    }

    /// A rotation that was refused keeps its root, so the approval still fits.
    pub(super) fn keep_rotation_root(&mut self, root: Option<Zeroizing<[u8; 32]>>) {
        if self.council().is_some() {
            self.council.rotation = root;
        }
    }

    /// Refuse the state about to be written if a council's approval is missing.
    pub(super) fn council_ready(&mut self) -> Result<(), VathiDbError> {
        let lens = [
            self.trusted.len(),
            self.retired.len(),
            self.grants.len(),
            self.epochs.len(),
            self.council.councils.len(),
            self.council.approvals.len(),
        ];
        if self.council.councils.is_empty() || self.council.checked == Some(lens) {
            return Ok(());
        }
        let epochs = self.epoch_starts();
        if let Some(act) = super::council_check::missing(&self.council_view(&epochs)) {
            return Err(VathiDbError::ApprovalNeeded(act));
        }
        self.council.checked = Some(lens);
        Ok(())
    }

    fn epoch_starts(&self) -> Vec<u64> {
        self.epochs.iter().map(|e| e.since).collect()
    }

    pub(super) fn council_view<'a>(&'a self, epochs: &'a [u64]) -> View<'a> {
        View {
            salt: &self.salt,
            trusted: &self.trusted,
            retired: &self.retired,
            grants: &self.grants,
            epochs,
            councils: &self.council.councils,
            approvals: &self.council.approvals,
        }
    }

    /// Approvals not yet in the file, for the next append.
    pub(super) fn new_approvals(&self) -> Vec<Entry> {
        let fresh = self.council.approvals.get(self.council.written..);
        fresh
            .unwrap_or_default()
            .iter()
            .map(Approval::entry)
            .collect()
    }

    /// Every council and approval, for a rewritten file.
    pub(super) fn council_entries(&self) -> impl Iterator<Item = Entry> + '_ {
        let c = self.council.councils.iter().map(Council::entry);
        c.chain(self.council.approvals.iter().map(Approval::entry))
    }
}
