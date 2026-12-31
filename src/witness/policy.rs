//! A trust policy: the witnesses to use, each with the key it must sign with, and how many must
//! answer. Written ahead of time from keys checked out of band, so nothing is trusted on first use.
//!
//! One rule per line; blank lines and lines starting with `#` are skipped:
//! - `witness <address> <ed25519 hex> <ml-dsa-65 hex>` (the key as `vathidb witness-key` prints it)
//! - `quorum <n>`: how many witnesses must answer (a majority by default)

use super::{QuorumAnchor, WitnessAnchor, decode_key};
use crate::VathiDbError;
use crate::signing::PublicSigner;
use crate::store::Anchor;

/// The witnesses and quorum a policy file names.
#[derive(Debug, Clone, PartialEq)]
pub struct TrustPolicy {
    /// Each witness's address and the key its answers must be signed with.
    pub witnesses: Vec<(String, PublicSigner)>,
    /// How many must answer; a majority when `None`.
    pub quorum: Option<usize>,
}

impl TrustPolicy {
    /// Parse a policy, refusing unknown rules, repeated witnesses or keys, and an empty list.
    pub fn parse(text: &str) -> Result<Self, VathiDbError> {
        let bad =
            |n: usize, why: &str| VathiDbError::Witness(format!("trust policy line {n}: {why}"));
        let mut policy = TrustPolicy {
            witnesses: Vec::new(),
            quorum: None,
        };
        for (i, line) in text.lines().enumerate().map(|(i, l)| (i + 1, l.trim())) {
            match line.split_once(' ') {
                _ if line.is_empty() || line.starts_with('#') => {}
                Some(("witness", rest)) => {
                    let (address, key) = rest
                        .trim()
                        .split_once(' ')
                        .ok_or_else(|| bad(i, "witness needs an address and a key"))?;
                    let key = decode_key(key).map_err(|_| bad(i, "bad witness key"))?;
                    if policy
                        .witnesses
                        .iter()
                        .any(|(a, k)| a == address || *k == key)
                    {
                        return Err(bad(i, "witness named twice"));
                    }
                    policy.witnesses.push((address.to_owned(), key));
                }
                Some(("quorum", n)) if policy.quorum.is_none() => {
                    policy.quorum = Some(
                        n.trim()
                            .parse()
                            .map_err(|_| bad(i, "quorum is not a number"))?,
                    );
                }
                _ => return Err(bad(i, "unknown rule")),
            }
        }
        match policy.witnesses.is_empty() {
            true => Err(VathiDbError::Witness(
                "trust policy names no witness".into(),
            )),
            false => Ok(policy),
        }
    }

    /// The anchor this policy describes: every witness pinned to its key.
    pub fn anchor(&self) -> Result<Box<dyn Anchor>, VathiDbError> {
        let mut pinned: Vec<super::quorum::Witness> = self
            .witnesses
            .iter()
            .map(|(a, k)| Box::new(WitnessAnchor::pinned(a, k.clone())) as super::quorum::Witness)
            .collect();
        let need = self.quorum.unwrap_or(pinned.len() / 2 + 1);
        match (pinned.len(), need) {
            (1, 1) => Ok(pinned.remove(0)),
            _ => Ok(Box::new(QuorumAnchor::new(pinned, need)?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::Identity;
    use crate::witness::encode_key;

    fn line(address: &str) -> String {
        format!(
            "witness {address} {}",
            encode_key(&Identity::generate().public())
        )
    }

    #[test]
    fn a_policy_lists_pinned_witnesses_and_a_quorum() {
        let text = format!(
            "# Pooja's witnesses\n{}\n\n{}\n{}\nquorum 3\n",
            line("a:1"),
            line("b:2"),
            line("c:3")
        );
        let policy = TrustPolicy::parse(&text).unwrap();
        assert_eq!(policy.witnesses.len(), 3);
        assert_eq!(policy.quorum, Some(3));
        assert!(policy.anchor().is_ok());
        let one = TrustPolicy::parse(&line("a:1")).unwrap();
        assert!(one.anchor().is_ok(), "one witness needs no quorum");
    }

    #[test]
    fn a_bad_policy_is_refused() {
        let twice = format!("{}\n{}", line("a:1"), line("a:1"));
        let low = format!("{}\n{}\nquorum 1", line("a:1"), line("b:2"));
        for text in [
            "",
            "# nothing\n",
            "witness a:1",
            "witness a:1 00 11",
            "trust everyone",
            &format!("{}\nquorum two", line("a:1")),
            &format!("{}\nquorum 1\nquorum 1", line("a:1")),
            &twice,
        ] {
            assert!(TrustPolicy::parse(text).is_err(), "{text}");
        }
        assert!(
            TrustPolicy::parse(&low).unwrap().anchor().is_err(),
            "a minority quorum"
        );
    }
}
