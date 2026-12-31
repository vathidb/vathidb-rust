//! Which admin changes a council must approve, checked by open, writes and the keyless audit.

use sha2::{Digest, Sha256};

use super::council::{Approval, Council, View, action, sha};
use super::entry::Entry;
use super::signers::key32;
use crate::VathiDbError;

/// SHA-256 over the first `counts` trusted signers, retirements, grants and epoch starts.
pub(super) fn state_hash(v: &View<'_>, counts: [u64; 4]) -> Option<[u8; 32]> {
    let [t, r, g, e] = counts.map(|n| n as usize);
    let mut h = Sha256::new();
    v.trusted.get(..t)?.iter().for_each(|k| h.update(k));
    h.update(super::retire::label(v.retired.get(..r)?));
    h.update(b"|");
    h.update(super::grants::label(v.grants.get(..g)?));
    h.update(b"|");
    v.epochs
        .get(..e)?
        .iter()
        .for_each(|s| h.update(s.to_be_bytes()));
    Some(h.finalize().into())
}

/// The first admin change no council approved, as the action text its members must sign.
pub(super) fn missing(v: &View<'_>) -> Option<String> {
    let approved = |c: &Council, act: &str| {
        v.approvals
            .iter()
            .any(|a| a.action == act && c.approves(v.salt, a))
    };
    // The council over list item `i` of kind `kind`: the last one set before it.
    let over = |kind: usize, i: usize| {
        v.councils
            .iter()
            .rev()
            .find(|c| c.counts[kind] as usize <= i)
    };
    for (j, c) in v.councils.iter().enumerate() {
        if state_hash(v, c.counts) != Some(c.state) {
            return Some(action::council(c));
        }
        let act = action::council(c);
        if j > 0 && !approved(&v.councils[j - 1], &act) {
            return Some(act);
        }
    }
    let mut owners = Vec::new();
    // Two rotations with no record between them share `since`, so each approval counts for one rotation only.
    let mut used = Vec::new();
    // Each approved rotation retires its old owner at the same position, with no approval of its own.
    let mut rotated = Vec::new();
    for (i, since) in v.epochs.iter().enumerate() {
        let Some(c) = over(3, i) else { continue };
        let prefix = format!("rotate|{since}|");
        let found = v.approvals.iter().enumerate().find(|(n, a)| {
            !used.contains(n) && a.action.starts_with(&prefix) && c.approves(v.salt, a)
        });
        match found.and_then(|(n, a)| Some((n, key32(&a.action[prefix.len()..]).ok()?))) {
            Some((n, owner)) => {
                used.push(n);
                owners.push(owner);
                rotated.push((*since, owner));
            }
            None => return Some(format!("{prefix}<new owner key>")),
        }
    }
    let needs = |kind: usize, i: usize, act: String| {
        over(kind, i).filter(|c| !approved(c, &act)).map(|_| act)
    };
    let signers = v
        .trusted
        .iter()
        .enumerate()
        .filter(|(_, k)| !owners.contains(k));
    let signers = signers.filter_map(|(i, k)| needs(0, i, action::signer(i, k)));
    let retired = v.retired.iter().enumerate().filter(|(_, r)| {
        let at = rotated
            .iter()
            .position(|(s, o)| *s == r.since && *o != r.ed25519);
        at.map(|n| rotated.remove(n)).is_none()
    });
    let retired: Vec<_> = retired.collect();
    let retired = retired
        .into_iter()
        .filter_map(|(i, r)| needs(1, i, action::retire(r)));
    let grants = v
        .grants
        .iter()
        .enumerate()
        .filter_map(|(i, g)| needs(2, i, action::grant(g)));
    signers.chain(retired).chain(grants).next()
}

/// Canonical text for the header tag.
pub(super) fn label(councils: &[Council], approvals: &[Approval]) -> String {
    let c = councils.iter().map(action::council);
    let a = approvals
        .iter()
        .map(|a| sha(&format!("{}\n{}", a.action, a.signatures_text())));
    c.chain(a).collect::<Vec<_>>().join(",")
}

/// Add a council or approval entry read from a log.
pub(super) fn read(
    e: Entry,
    c: &mut Vec<Council>,
    a: &mut Vec<Approval>,
) -> Result<(), VathiDbError> {
    match e {
        Entry::Council {
            members,
            k,
            counts,
            state,
        } => c.push(Council::parse(&members, k, &counts, &state)?),
        Entry::Approval { action, signatures } => a.push(Approval::parse(&action, &signatures)?),
        _ => return Err(VathiDbError::Corrupt(0)),
    }
    Ok(())
}
