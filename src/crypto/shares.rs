//! Recovery key shares: a recovery key split so any `k` of `n` people can rebuild it.

use zeroize::Zeroizing;

use super::recovery::RecoveryKey;
use super::{random_bytes, shamir};
use crate::VathiDbError;
use crate::encoding::decode_hex;

const PREFIX: &str = "vathidb-share-1";

/// One share of a recovery key. Its text names the split it belongs to, how many shares are
/// needed and its number; wiped from memory when dropped.
pub struct RecoveryShare {
    set: [u8; 4],
    needed: u8,
    x: u8,
    /// On the heap, so moving a share moves a pointer and leaves no copy of its value behind.
    y: Box<Zeroizing<[u8; 32]>>,
}

fn bad(why: &str) -> VathiDbError {
    VathiDbError::BadSecret(format!("invalid recovery share: {why}"))
}

impl RecoveryKey {
    /// Split this key into `n` shares, any `k` of which rebuild it (2 <= k <= n <= 255).
    pub fn split(&self, k: u8, n: u8) -> Result<Vec<RecoveryShare>, VathiDbError> {
        if k < 2 || k > n {
            return Err(bad("need 2 <= k <= n"));
        }
        let set = random_bytes::<4>();
        // Each share's value is written straight into its own heap buffer, never copied.
        let mut out: Vec<RecoveryShare> = (1..=n)
            .map(|x| RecoveryShare {
                set,
                needed: k,
                x,
                y: Box::new(Zeroizing::new([0u8; 32])),
            })
            .collect();
        let mut ys: Vec<&mut [u8; 32]> = out.iter_mut().map(|s| &mut **s.y).collect();
        shamir::split(self.bytes(), k, &mut ys);
        Ok(out)
    }

    /// Rebuild a recovery key from at least as many shares of one split as it needs.
    pub fn combine(shares: &[RecoveryShare]) -> Result<Self, VathiDbError> {
        let first = shares.first().ok_or_else(|| bad("no shares"))?;
        let mut xs: Vec<u8> = shares.iter().map(|s| s.x).collect();
        xs.sort_unstable();
        xs.dedup();
        if shares
            .iter()
            .any(|s| s.set != first.set || s.needed != first.needed)
        {
            return Err(bad("shares come from different splits"));
        }
        if xs.len() != shares.len() {
            return Err(bad("the same share was given twice"));
        }
        if shares.len() < first.needed as usize {
            return Err(bad(&format!(
                "{} of {} shares needed",
                shares.len(),
                first.needed
            )));
        }
        let points: Vec<_> = shares.iter().map(|s| (s.x, &**s.y)).collect();
        Ok(RecoveryKey::from_bytes(&shamir::combine(&points)))
    }
}

impl RecoveryShare {
    /// How many shares of its split rebuild the key.
    pub fn needed(&self) -> u8 {
        self.needed
    }

    /// The share as one line to write down or hand over.
    pub fn to_text(&self) -> Zeroizing<String> {
        let head = format!(
            "{PREFIX}-{}-{}-{}-",
            hex::encode(self.set),
            self.needed,
            self.x
        );
        super::hex_text(&head, &self.y[..])
    }

    /// Read a share written by `to_text`; spaces and capital letters are ignored.
    pub fn parse(text: &str) -> Result<Self, VathiDbError> {
        let mut kept = Zeroizing::new(String::with_capacity(text.len()));
        kept.extend(text.chars().filter(|c| !c.is_whitespace()));
        let mut text = kept;
        text.make_ascii_lowercase();
        let rest = text.strip_prefix(PREFIX).and_then(|r| r.strip_prefix('-'));
        let parts: Vec<&str> = rest
            .ok_or_else(|| bad("not a vathidb share"))?
            .split('-')
            .collect();
        let [set, needed, x, y] = parts[..] else {
            return Err(bad("wrong number of parts"));
        };
        let mut share = RecoveryShare {
            set: decode_hex(set).ok_or_else(|| bad("bad split id"))?,
            needed: needed.parse().map_err(|_| bad("bad count"))?,
            x: x.parse().map_err(|_| bad("bad number"))?,
            y: Box::new(Zeroizing::new([0u8; 32])),
        };
        hex::decode_to_slice(y, &mut share.y[..]).map_err(|_| bad("bad value"))?;
        if share.x == 0 || share.needed < 2 {
            return Err(bad("bad number or count"));
        }
        Ok(share)
    }
}

impl zeroize::ZeroizeOnDrop for RecoveryShare {}
