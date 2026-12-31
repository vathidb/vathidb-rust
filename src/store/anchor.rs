//! Rollback protection: the latest record count and head hash, kept outside the database file.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::chain::Record;
use crate::crypto;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::{Labels, VathiDbError};

/// Where anchors are stored; implement this to keep them somewhere other than local disk.
/// `Send`, so a `Store` can move to another thread or sit behind a `Mutex`.
pub trait Anchor: Send + Sync {
    /// Load the anchor for the database with this salt, if one exists.
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError>;
    /// Save the anchor for the database with this salt.
    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError>;

    /// Save, giving `prove(old_count)` to a keeper that wants proof that the new records only
    /// extend the ones it saw; keepers that compare nothing ignore it.
    fn save_proven(&self, salt: &[u8], data: &str, _prove: Prove<'_>) -> Result<(), VathiDbError> {
        self.save(salt, data)
    }

    /// Load, where a keeper of several copies counts only those `valid` accepts.
    fn load_valid(&self, salt: &[u8], _valid: Valid<'_>) -> Result<Option<String>, VathiDbError> {
        self.load(salt)
    }

    /// Names that tell this keeper apart from others, such as a witness's address and key; a quorum refuses repeats.
    fn names(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Whether an anchor's tag and owner signature check out, given to `Anchor::load_valid`.
pub type Valid<'a> = &'a dyn Fn(&str) -> bool;

/// Builds the consistency proof from an older record count to the current one.
pub type Prove<'a> = &'a dyn Fn(u64) -> Result<Vec<[u8; 32]>, VathiDbError>;

/// What an anchor records about the database now.
pub struct State {
    pub count: u64,
    pub head: [u8; 32],
    pub settings: Settings,
    /// Merkle root over the first `count` records.
    pub root: [u8; 32],
}

/// A boxed anchor, so the anchor can be chosen at run time.
impl Anchor for Box<dyn Anchor> {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        (**self).load(salt)
    }
    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        (**self).save(salt, data)
    }
    fn save_proven(&self, salt: &[u8], data: &str, prove: Prove<'_>) -> Result<(), VathiDbError> {
        (**self).save_proven(salt, data, prove)
    }
    fn load_valid(&self, salt: &[u8], valid: Valid<'_>) -> Result<Option<String>, VathiDbError> {
        (**self).load_valid(salt, valid)
    }
    fn names(&self) -> Vec<String> {
        (**self).names()
    }
}
/// Signer keys, retirements and grants a file holds; these lists only grow, so fewer means an
/// older copy. Anchors written before retirements and grants were covered have none.
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq)]
pub struct Settings {
    pub signers: u64,
    pub pq: u64,
    pub slh: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<u64>,
    /// k-of-n councils; absent until one is set, so older anchors are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub councils: Option<u64>,
}

impl Settings {
    /// The counts an owner signs and a witness compares, in order.
    pub(crate) fn counts(&self) -> Vec<u64> {
        let mut all = vec![self.signers, self.pq, self.slh];
        all.extend(
            self.retired
                .zip(self.grants)
                .map(|(r, g)| [r, g])
                .into_iter()
                .flatten(),
        );
        all.extend(self.councils);
        all
    }
}

/// The last state the anchor saw; anchors written before settings were covered have none.
#[derive(Serialize, Deserialize)]
struct Head {
    count: u64,
    head: String,
    #[serde(default)]
    settings: Option<Settings>,
    /// Absent on anchors written before roots were covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root: Option<String>,
    tag: String,
    /// The owner's key and signature, so a witness lets only the owner move the anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
    /// After key rotations: each earlier owner's signature handing the anchor to the next.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    passes: Option<String>,
}

/// True if `data` is exactly the text a store writes for an anchor, with nothing added.
pub(crate) fn is_canonical(data: &str) -> bool {
    let head = serde_json::from_str::<Head>(data).ok();
    head.and_then(|h| serde_json::to_string(&h).ok()).as_deref() == Some(data)
}

/// Fail if `records` is older than, or diverges from, the anchored state. True if the anchor
/// already holds exactly this state under the newest key, so there is nothing to save.
pub fn check(
    anchor: &dyn Anchor,
    salt: &[u8],
    keys: &[&[u8; 32]],
    labels: Labels,
    records: &[Arc<Record>],
    settings: Settings,
) -> Result<bool, VathiDbError> {
    let under_any = |d: &str| {
        let mut tried = keys.iter().map(|k| verified(d, salt, k, labels));
        let first = tried.next().unwrap_or(Err(VathiDbError::AnchorTampered));
        first.or_else(|e| tried.find(Result::is_ok).unwrap_or(Err(e)))
    };
    let newer = |d: &str| super::anchor_owner::handed_on_from(d, salt, keys);
    let Some(data) = anchor.load_valid(salt, &|d| under_any(d).is_ok() || newer(d))? else {
        return Ok(false); // First use on this machine: nothing to compare against yet.
    };
    let saved = under_any(&data).map_err(|e| match newer(&data) {
        true => VathiDbError::AnchorFromNewerKeys,
        false => e,
    })?;
    let newest = keys
        .last()
        .is_some_and(|k| verified(&data, salt, k, labels).is_ok());
    if let Some(s) = saved.settings {
        settings_kept(s, settings)?;
    }
    let found = records.len() as u64;
    if found < saved.count {
        return Err(VathiDbError::RolledBack {
            anchored: saved.count,
            found,
        });
    }
    if saved.count > 0 {
        let at = saved.count - 1;
        let expected = decode_hex::<32>(&saved.head).ok_or(VathiDbError::Authentication)?;
        if records[at as usize].hash() != expected {
            return Err(VathiDbError::HistoryMismatch(at));
        }
    }
    Ok(newest && found == saved.count && saved.root.is_some() && saved.settings == Some(settings))
}

/// The anchor in `data`, once its tag and any owner signature check out.
fn verified(data: &str, salt: &[u8], key: &[u8; 32], labels: Labels) -> Result<Head, VathiDbError> {
    let saved: Head = serde_json::from_str(data)?;
    let tag = decode_hex_vec(&saved.tag).ok_or(VathiDbError::Authentication)?;
    crypto::mac_verify(key, &tag_bytes(labels, salt, &saved), &tag)
        .map_err(|_| VathiDbError::AnchorTampered)?;
    let sealed = (saved.owner.clone(), saved.sig.clone());
    if (sealed.0.is_some() || sealed.1.is_some()) && sealed != owner_seal(&saved, salt, key) {
        return Err(VathiDbError::AnchorTampered);
    }
    Ok(saved)
}

/// Record the current state so later opens can detect a rollback.
pub fn update(
    anchor: &dyn Anchor,
    salt: &[u8],
    keys: &[&[u8; 32]],
    labels: Labels,
    now: State,
    prove: Prove<'_>,
) -> Result<(), VathiDbError> {
    let key = *keys.last().ok_or(VathiDbError::AnchorTampered)?;
    let mut head = Head {
        count: now.count,
        head: hex::encode(now.head),
        settings: Some(now.settings),
        root: Some(hex::encode(now.root)),
        tag: String::new(),
        owner: None,
        sig: None,
        passes: super::anchor_owner::passes(salt, keys),
    };
    head.tag = hex::encode(crypto::mac(key, &tag_bytes(labels, salt, &head))?);
    (head.owner, head.sig) = owner_seal(&head, salt, key);
    anchor.save_proven(salt, &serde_json::to_string(&head)?, prove)
}

/// The owner key and signature `head` should carry; signing is deterministic, so a stored pair
/// can be checked by making it again.
fn owner_seal(head: &Head, salt: &[u8], key: &[u8; 32]) -> (Option<String>, Option<String>) {
    let s = head.settings.unwrap_or_default();
    let (owner, sig) = super::anchor_owner::Signed {
        salt,
        count: head.count,
        head: &head.head,
        keys: s.counts(),
        root: head.root.as_deref(),
        tag: &head.tag,
    }
    .seal(key);
    (Some(owner), Some(sig))
}

/// Fail if the file has fewer of any kind of signer key than the anchor saw.
fn settings_kept(saved: Settings, now: Settings) -> Result<(), VathiDbError> {
    let pairs = [
        ("trusted signers", saved.signers, now.signers),
        ("ML-DSA keys", saved.pq, now.pq),
        ("SLH-DSA keys", saved.slh, now.slh),
        (
            "signer retirements",
            saved.retired.unwrap_or(0),
            now.retired.unwrap_or(0),
        ),
        ("grants", saved.grants.unwrap_or(0), now.grants.unwrap_or(0)),
        (
            "councils",
            saved.councils.unwrap_or(0),
            now.councils.unwrap_or(0),
        ),
    ];
    match pairs.into_iter().find(|(_, a, f)| f < a) {
        Some((what, anchored, found)) => Err(VathiDbError::SettingsRolledBack {
            what,
            anchored,
            found,
        }),
        None => Ok(()),
    }
}

fn tag_bytes(labels: Labels, salt: &[u8], h: &Head) -> Vec<u8> {
    let base = format!("{}|anchor|", labels.name());
    let rest = format!(
        "salt={}|count={}|head={}",
        hex::encode(salt),
        h.count,
        h.head
    );
    let keys = |s: Settings| format!("signers={}|pq={}|slh={}", s.signers, s.pq, s.slh);
    match (h.settings, &h.root) {
        (None, _) => format!("{base}v1|{rest}"),
        (Some(s), None) => format!("{base}v2|{rest}|{}", keys(s)),
        (
            Some(
                s @ Settings {
                    retired: Some(r),
                    grants: Some(g),
                    ..
                },
            ),
            Some(root),
        ) => {
            let council = s
                .councils
                .map(|c| format!("|councils={c}"))
                .unwrap_or_default();
            format!(
                "{base}v4|{rest}|{}|retired={r}|grants={g}{council}|root={root}",
                keys(s)
            )
        }
        (Some(s), Some(root)) => format!("{base}v3|{rest}|{}|root={root}", keys(s)),
    }
    .into_bytes()
}

#[cfg(test)]
mod tests;
