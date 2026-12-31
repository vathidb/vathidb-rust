//! The owner's signature on an anchor, so a witness moves an anchor only for its owner.

use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

use crate::crypto::hmac::hmac_sha256;
use crate::encoding::decode_hex;

/// The anchor fields the owner signs; the tag ties them to the database's key.
pub(crate) struct Signed<'a> {
    pub salt: &'a [u8],
    pub count: u64,
    pub head: &'a str,
    /// Signers, ML-DSA and SLH-DSA keys, then retirements and grants on newer anchors.
    pub keys: Vec<u64>,
    pub root: Option<&'a str>,
    pub tag: &'a str,
}

impl Signed<'_> {
    fn message(&self) -> Vec<u8> {
        let k = |i: usize| self.keys.get(i).copied().unwrap_or(0);
        let more = match self.keys.len() > 3 {
            true => format!("|retired={}|grants={}", k(3), k(4)),
            false => String::new(),
        };
        let more = match self.keys.get(5) {
            Some(c) => format!("{more}|councils={c}"),
            None => more,
        };
        format!(
            "vathidb|anchor-owner|v1|salt={}|count={}|head={}|signers={}|pq={}|slh={}{more}|root={}|tag={}",
            hex::encode(self.salt),
            self.count,
            self.head,
            k(0),
            k(1),
            k(2),
            self.root.unwrap_or(""),
            self.tag
        )
        .into_bytes()
    }

    /// The owner key and signature for these fields, from the database's anchor key.
    pub fn seal(&self, anchor_key: &[u8; 32]) -> (String, String) {
        let key = signing_key(anchor_key);
        let sig = key.sign(&self.message()).to_bytes();
        (
            hex::encode(key.verifying_key().to_bytes()),
            hex::encode(sig),
        )
    }

    /// True if `sig` (hex) is `owner`'s (hex) signature on these fields.
    pub fn verify(&self, owner: &str, sig: &str) -> bool {
        match (decode_hex::<32>(owner), decode_hex::<64>(sig)) {
            (Some(o), Some(s)) => crate::signing::verify(&o, &self.message(), &s),
            _ => false,
        }
    }
}

/// Most key rotations an anchor carries handovers for; a witness further behind refuses it.
const MAX_PASSES: usize = 8;

/// The owner key (hex) that signs anchors made under `anchor_key`.
pub(crate) fn owner_public(anchor_key: &[u8; 32]) -> String {
    hex::encode(signing_key(anchor_key).verifying_key().to_bytes())
}

fn signing_key(anchor_key: &[u8; 32]) -> SigningKey {
    let seed = Zeroizing::new(hmac_sha256(anchor_key, b"vathidb|anchor-owner|v1"));
    SigningKey::from_bytes(&seed)
}

fn handover(salt: &[u8], to: &str) -> Vec<u8> {
    format!(
        "vathidb|anchor-handover|v1|salt={}|to={to}",
        hex::encode(salt)
    )
    .into_bytes()
}

/// `from:sig` for each of the last rotations, comma-separated: each epoch's owner key signing
/// the next one's, so a witness that knows an older owner lets the current one move the anchor.
pub(crate) fn passes(salt: &[u8], keys: &[&[u8; 32]]) -> Option<String> {
    let owners: Vec<SigningKey> = keys.iter().map(|k| signing_key(k)).collect();
    let pairs: Vec<String> = owners
        .windows(2)
        .map(|w| {
            let to = hex::encode(w[1].verifying_key().to_bytes());
            let sig = w[0].sign(&handover(salt, &to)).to_bytes();
            format!(
                "{}:{}",
                hex::encode(w[0].verifying_key().to_bytes()),
                hex::encode(sig)
            )
        })
        .collect();
    let last = &pairs[pairs.len().saturating_sub(MAX_PASSES)..];
    (!last.is_empty()).then(|| last.join(","))
}

/// The earlier owners whose handovers, followed in order, lead to `owner`.
pub(crate) fn earlier_owners(salt: &[u8], owner: &str, passes: &str) -> Vec<String> {
    let (mut next, mut found) = (owner.to_owned(), Vec::new());
    for pass in passes.split(',').rev() {
        let Some((from, sig)) = pass.split_once(':') else {
            break;
        };
        let ok = match (decode_hex::<32>(from), decode_hex::<64>(sig)) {
            (Some(f), Some(s)) => crate::signing::verify(&f, &handover(salt, &next), &s),
            _ => false,
        };
        if !ok {
            break;
        }
        found.push(from.to_owned());
        next = from.to_owned();
    }
    found
}

/// True if `owner` (hex) signed `data`'s anchor and was handed the anchor, through key
/// rotations, from the owner of one of `keys`: the anchor is newer than those keys.
pub(crate) fn handed_on_from(data: &str, salt: &[u8], keys: &[&[u8; 32]]) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(data) else {
        return false;
    };
    let text = |k: &str| v.get(k).and_then(serde_json::Value::as_str);
    let (Some(owner), Some(sig), Some(passes)) = (text("owner"), text("sig"), text("passes"))
    else {
        return false;
    };
    let settings = serde_json::from_value::<super::anchor::Settings>(v["settings"].clone());
    let signed = Signed {
        salt,
        count: v["count"].as_u64().unwrap_or(0),
        head: text("head").unwrap_or(""),
        keys: settings.map(|s| s.counts()).unwrap_or_default(),
        root: text("root"),
        tag: text("tag").unwrap_or(""),
    };
    let earlier = earlier_owners(salt, owner, passes);
    signed.verify(owner, sig)
        && keys.iter().any(|k| {
            let ours = hex::encode(signing_key(k).verifying_key().to_bytes());
            earlier.contains(&ours)
        })
}
