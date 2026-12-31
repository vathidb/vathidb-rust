//! k-of-n owner signing: after a council is set, admin changes need k of its n members' signatures.

use sha2::{Digest, Sha256};

use super::entry::Entry;
use super::grants::Grant;
use super::signers::SignerKey;
use crate::VathiDbError;
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::signing::{self, Identity, Level, pq};

/// The most members a council may have.
pub const MAX_MEMBERS: usize = 16;
/// Context string for members' ML-DSA signatures.
const CONTEXT: &[u8] = b"vathidb council";

/// One council member's public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The member's Ed25519 key.
    pub ed25519: [u8; 32],
    /// The member's ML-DSA-87 key.
    pub ml_dsa: Vec<u8>,
}

/// The members, how many must sign, and the admin state it took over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Council {
    /// Everyone who may sign, in order: a signature names its member by place.
    pub members: Vec<Member>,
    /// How many different members must sign.
    pub k: u32,
    /// Trusted signers, retirements, grants and key epochs when it was set.
    pub counts: [u64; 4],
    /// SHA-256 of those first entries, so none of them can change later.
    pub state: [u8; 32],
}

/// One member's signatures over an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberSignature {
    /// The member's place in the council.
    pub member: u32,
    /// Ed25519 signature.
    pub ed25519: [u8; 64],
    /// ML-DSA-87 signature.
    pub ml_dsa: Vec<u8>,
}

/// Signatures from council members over one action's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The action text that was signed.
    pub action: String,
    /// One entry per member who signed.
    pub signatures: Vec<MemberSignature>,
}

/// The admin state a council check reads.
pub(super) struct View<'a> {
    pub salt: &'a [u8],
    pub trusted: &'a [[u8; 32]],
    pub retired: &'a [SignerKey],
    pub grants: &'a [Grant],
    pub epochs: &'a [u64],
    pub councils: &'a [Council],
    pub approvals: &'a [Approval],
}

impl Member {
    /// The member line others are given: Ed25519 and ML-DSA-87 keys in hex.
    pub fn line(&self) -> String {
        format!(
            "{}:{}",
            hex::encode(self.ed25519),
            hex::encode(&self.ml_dsa)
        )
    }

    /// Parse a member line; the ML-DSA key must be ML-DSA-87.
    pub fn parse(line: &str) -> Result<Self, VathiDbError> {
        let bad = || VathiDbError::InvalidQuery(format!("not a council member line: {line}"));
        let (ed, ml) = line.split_once(':').ok_or_else(bad)?;
        let ml_dsa = decode_hex_vec(ml).filter(|k| k.len() == pq::public_key_len(Level::High));
        Ok(Member {
            ed25519: decode_hex::<32>(ed).ok_or_else(bad)?,
            ml_dsa: ml_dsa.ok_or_else(bad)?,
        })
    }

    /// The public keys of a member identity.
    pub fn of(id: &Identity) -> Self {
        let p = id.at_level(Level::High).public();
        Member {
            ed25519: p.ed25519,
            ml_dsa: p.ml_dsa,
        }
    }
}

/// The bytes a member signs for `action` in the database with `salt`.
pub fn message(salt: &[u8], action: &str) -> Vec<u8> {
    format!(
        "vathidb|council-approval|v1|salt={}|{action}",
        hex::encode(salt)
    )
    .into_bytes()
}

/// Sign an action (the text a refused change names) as member number `member`.
pub fn sign(id: &Identity, member: u32, salt: &[u8], action: &str) -> MemberSignature {
    let id = id.at_level(Level::High);
    let msg = message(salt, action);
    MemberSignature {
        member,
        ed25519: id.sign(&msg),
        ml_dsa: id.sign_pq(&msg, CONTEXT),
    }
}

pub(super) fn sha(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

fn members_text(members: &[Member]) -> String {
    members
        .iter()
        .map(Member::line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The action text for each admin change.
pub(super) mod action {
    use super::*;

    pub fn council(c: &Council) -> String {
        let counts = c.counts.map(|n| n.to_string()).join(",");
        let state = hex::encode(c.state);
        let members = sha(&members_text(&c.members));
        format!("council|{}|{counts}|{state}|{members}", c.k)
    }

    pub fn grant(g: &Grant) -> String {
        let collections = sha(&g.collections.join("\n"));
        format!("grant|{}|{}|{collections}", hex::encode(g.ed25519), g.since)
    }

    pub fn retire(r: &SignerKey) -> String {
        format!("retire|{}|{}", hex::encode(r.ed25519), r.since)
    }

    pub fn signer(index: usize, key: &[u8; 32]) -> String {
        format!("signer|{index}|{}", hex::encode(key))
    }

    pub fn rotate(since: u64, owner: &[u8; 32]) -> String {
        format!("rotate|{since}|{}", hex::encode(owner))
    }
}

impl Council {
    /// Refuse a council that could never sign or has a member twice.
    pub(super) fn check_shape(&self) -> Result<(), VathiDbError> {
        let n = self.members.len();
        let mut keys: Vec<_> = self.members.iter().map(|m| m.ed25519).collect();
        keys.sort_unstable();
        keys.dedup();
        if n == 0 || n > MAX_MEMBERS || keys.len() != n || self.k == 0 || self.k as usize > n {
            return Err(VathiDbError::InvalidQuery(format!(
                "a council needs 1 to {MAX_MEMBERS} different members and k from 1 to their number"
            )));
        }
        Ok(())
    }

    /// True if `a` holds valid signatures from at least k different members over its action.
    pub(super) fn approves(&self, salt: &[u8], a: &Approval) -> bool {
        let msg = message(salt, &a.action);
        let mut signed: Vec<u32> = a
            .signatures
            .iter()
            .filter(|s| {
                self.members.get(s.member as usize).is_some_and(|m| {
                    signing::verify(&m.ed25519, &msg, &s.ed25519)
                        && pq::verify(&m.ml_dsa, &msg, &s.ml_dsa, CONTEXT)
                })
            })
            .map(|s| s.member)
            .collect();
        signed.sort_unstable();
        signed.dedup();
        signed.len() >= self.k as usize
    }

    /// As a log entry.
    pub(super) fn entry(&self) -> Entry {
        Entry::Council {
            members: members_text(&self.members),
            k: self.k,
            counts: self.counts.map(|n| n.to_string()).join(","),
            state: hex::encode(self.state),
        }
    }

    pub(super) fn parse(
        members: &str,
        k: u32,
        counts: &str,
        state: &str,
    ) -> Result<Self, VathiDbError> {
        let bad = || VathiDbError::Corrupt(0);
        let counts: Vec<u64> = counts
            .split(',')
            .map(crate::encoding::parse_decimal)
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        let c = Council {
            members: members
                .split('\n')
                .map(Member::parse)
                .collect::<Result<_, _>>()
                .map_err(|_| bad())?,
            k,
            counts: counts.try_into().map_err(|_| bad())?,
            state: decode_hex::<32>(state).ok_or_else(bad)?,
        };
        c.check_shape().map_err(|_| bad())?;
        Ok(c)
    }
}

impl Approval {
    pub(super) fn signatures_text(&self) -> String {
        let one = |s: &MemberSignature| {
            format!(
                "{}:{}:{}",
                s.member,
                hex::encode(s.ed25519),
                hex::encode(&s.ml_dsa)
            )
        };
        self.signatures
            .iter()
            .map(one)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub(super) fn entry(&self) -> Entry {
        Entry::Approval {
            action: self.action.clone(),
            signatures: self.signatures_text(),
        }
    }

    pub(super) fn parse(action: &str, signatures: &str) -> Result<Self, VathiDbError> {
        let one = |line: &str| -> Option<MemberSignature> {
            let mut parts = line.split(':');
            let s = MemberSignature {
                member: crate::encoding::parse_decimal(parts.next()?)?,
                ed25519: decode_hex::<64>(parts.next()?)?,
                ml_dsa: decode_hex_vec(parts.next()?)?,
            };
            parts.next().is_none().then_some(s)
        };
        let signatures = signatures.split('\n').map(one).collect::<Option<_>>();
        Ok(Approval {
            action: action.to_owned(),
            signatures: signatures.ok_or(VathiDbError::Corrupt(0))?,
        })
    }
}
