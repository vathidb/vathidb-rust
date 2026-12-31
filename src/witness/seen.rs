//! The parts of an anchor a witness reads and compares.

use serde_json::Value;

use crate::VathiDbError;
use crate::encoding::decode_hex;
use crate::store::anchor_owner::Signed;

/// The parts of an anchor the witness compares.
#[derive(PartialEq)]
pub(crate) struct Seen {
    pub(super) count: u64,
    pub(super) head: String,
    /// Signer keys, then retirements, grants and councils on anchors that cover them.
    pub(super) keys: Vec<u64>,
    /// The Merkle root, on anchors that carry one.
    pub(super) root: Option<[u8; 32]>,
    /// The owner's key, if the owner signed this anchor and the signature is valid.
    pub(super) owner: Option<String>,
    /// True if the anchor carries an owner key or signature that does not verify.
    pub(super) bad_owner: bool,
    /// Earlier owners that handed the anchor on, through key rotations, to `owner`.
    pub(super) earlier: Vec<String>,
}

pub(crate) fn seen(salt: &[u8], data: &str) -> Result<Seen, VathiDbError> {
    let bad = || VathiDbError::Witness("not an anchor".into());
    let v: Value = serde_json::from_str(data).map_err(|_| bad())?;
    let n = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64);
    let settings = v.get("settings").unwrap_or(&Value::Null);
    let mut keys: Vec<u64> = ["signers", "pq", "slh"]
        .map(|k| n(settings, k).unwrap_or(0))
        .to_vec();
    if let (Some(r), Some(g)) = (n(settings, "retired"), n(settings, "grants")) {
        keys.extend([r, g]);
    }
    // As the store counts them: the owner's signature covers councils too, and a drop is refused.
    keys.extend(n(settings, "councils"));
    let root = match v.get("root") {
        None => None,
        Some(r) => Some(r.as_str().and_then(decode_hex::<32>).ok_or_else(bad)?),
    };
    let text = |k: &str| v.get(k).and_then(Value::as_str);
    let (count, head) = (
        n(&v, "count").ok_or_else(bad)?,
        text("head").ok_or_else(bad)?,
    );
    let (owner, sig) = (text("owner"), text("sig"));
    let signed = Signed {
        salt,
        count,
        head,
        keys: keys.clone(),
        root: text("root"),
        tag: text("tag").unwrap_or(""),
    };
    let valid = matches!((owner, sig), (Some(o), Some(s)) if signed.verify(o, s));
    let earlier = match (owner.filter(|_| valid), text("passes")) {
        (Some(o), Some(p)) => crate::store::anchor_owner::earlier_owners(salt, o, p),
        _ => Vec::new(),
    };
    Ok(Seen {
        earlier,
        root,
        count,
        head: head.to_owned(),
        keys,
        owner: owner.filter(|_| valid).map(str::to_owned),
        bad_owner: (owner.is_some() || sig.is_some()) && !valid,
    })
}
