//! Whether one keyless audit of a database can be a later state of another: every list a
//! database keeps only grows, and a signer's keys change only by moving to a higher level.

use crate::store::{Audit, Signer};

/// What `now` lost or changed against `old`, if it can't be a later state of it. Records are
/// left to the caller, which reports them as a rollback or a changed history.
pub(crate) fn lost_since(old: &Audit, now: &Audit) -> Option<String> {
    let fewer = [
        ("key rotations", old.rotations, now.rotations),
        ("signer retirements", old.retirements, now.retirements),
        ("grants", old.grants, now.grants),
    ];
    if let Some((what, was, is)) = fewer.into_iter().find(|(_, was, is)| is < was) {
        return Some(format!("{what} went from {was} to {is}"));
    }
    for s in &old.signers {
        let key = hex::encode(s.key);
        let Some(n) = now.signers.iter().find(|n| n.key == s.key) else {
            return Some(format!("signer {key} disappeared"));
        };
        if s.retired && !(n.retired && n.retired_until == s.retired_until) {
            return Some(format!(
                "the retirement of signer {key} disappeared or moved"
            ));
        }
        if !kept_keys(s, n) {
            return Some(format!(
                "signer {key}'s post-quantum keys changed without a level upgrade"
            ));
        }
    }
    None
}

/// A signer's ML-DSA and SLH-DSA keys stay, or change only as its level goes up.
pub(crate) fn kept_keys(old: &Signer, now: &Signer) -> bool {
    let upgraded = now.level > old.level;
    let kept = |o: Option<[u8; 32]>, n: Option<[u8; 32]>| {
        o.is_none() || o == n || (upgraded && n.is_some())
    };
    now.level >= old.level && kept(old.pq, now.pq) && kept(old.slh, now.slh)
}

/// The renewals beside `path` (`<path>.renewals`), checked against its records without the
/// password: how many there are, or None if there is no renewals file.
pub(crate) fn renewals_beside(
    path: &std::path::Path,
    audit: &crate::store::Audit,
) -> Result<Option<usize>, crate::VathiDbError> {
    let mut name = path.as_os_str().to_owned();
    name.push(".renewals");
    let text = match crate::store::read_regular(&name) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let salt = crate::store::database_salt(path)?;
    let signers: Vec<[u8; 32]> = audit.signers.iter().map(|s| s.key).collect();
    crate::store::check_renewals(&text, &salt, &audit.hashes, &signers).map(Some)
}
