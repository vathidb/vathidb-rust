//! Signature strength levels and the algorithm identifiers each one uses.

/// How strong a signer's post-quantum keys are. Raising it is one-way: a signer's newer keys are
/// never weaker than its older ones.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Default,
    serde::Serialize,
    serde::Deserialize,
)]
pub enum Level {
    /// ML-DSA-65 and SLH-DSA-SHA2-128s (NIST category 3 and 1).
    #[default]
    Standard,
    /// ML-DSA-87 and SLH-DSA-SHA2-256s (NIST category 5).
    High,
}

impl Level {
    /// Every level, weakest first.
    pub const ALL: [Level; 2] = [Level::Standard, Level::High];

    /// Identifier of this level's ML-DSA parameter set.
    pub fn ml_dsa(self) -> &'static str {
        match self {
            Level::Standard => "ml-dsa-65",
            Level::High => "ml-dsa-87",
        }
    }

    /// Identifier of this level's SLH-DSA parameter set.
    pub fn slh_dsa(self) -> &'static str {
        match self {
            Level::Standard => "slh-dsa-sha2-128s",
            Level::High => "slh-dsa-sha2-256s",
        }
    }

    /// The level whose ML-DSA public keys have this length.
    pub fn of_ml_dsa_key(key: &[u8]) -> Option<Level> {
        Self::ALL
            .into_iter()
            .find(|l| super::pq::public_key_len(*l) == key.len())
    }

    /// The level whose SLH-DSA public keys have this length.
    pub fn of_slh_key(key: &[u8]) -> Option<Level> {
        Self::ALL
            .into_iter()
            .find(|l| super::slh::public_key_len(*l) == key.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_lengths_name_one_level_each() {
        for l in Level::ALL {
            let pq = vec![0; super::super::pq::public_key_len(l)];
            let slh = vec![0; super::super::slh::public_key_len(l)];
            assert_eq!(Level::of_ml_dsa_key(&pq), Some(l));
            assert_eq!(Level::of_slh_key(&slh), Some(l));
        }
        assert_eq!(Level::of_ml_dsa_key(&[0; 33]), None);
        assert!(Level::Standard < Level::High);
    }
}
