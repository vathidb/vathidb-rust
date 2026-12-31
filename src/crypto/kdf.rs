//! Argon2id cost settings, stored in each database so they can be raised for new databases.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

use crate::VathiDbError;

/// OWASP's minimum: 19 MiB of memory, 2 passes, 1 lane. Nothing weaker is created or opened.
const MIN_MEMORY_KIB: u32 = 19 * 1024;
const MIN_ITERATIONS: u32 = 2;
const MIN_PARALLELISM: u32 = 1;

/// Default for new databases: 256 MiB, 3 passes, 4 lanes (in line with RFC 9106), about 13x the
/// memory of the minimum, so every password guess costs an attacker far more.
const DEFAULT_MEMORY_KIB: u32 = 256 * 1024;
const DEFAULT_ITERATIONS: u32 = 3;
const DEFAULT_PARALLELISM: u32 = 4;

/// Upper bounds stop a malicious file from making `open` use huge memory or time.
const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024;
const MAX_ITERATIONS: u32 = 16;
const MAX_PARALLELISM: u32 = 16;
/// Memory times passes, in KiB: 4 GiB of work, about 5x the default, so one slot stays affordable.
const MAX_WORK_KIB: u64 = 4 * 1024 * 1024;

/// PBKDF2-HMAC-SHA256 rounds for the FIPS profile: OWASP's minimum, and the abuse limit.
const FIPS_ITERATIONS: u32 = 600_000;
const MAX_FIPS_ITERATIONS: u32 = 10_000_000;

/// How expensive each password guess is: more memory and passes mean slower cracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    /// Memory per guess, in KiB.
    pub memory_kib: u32,
    /// Number of passes over the memory.
    pub iterations: u32,
    /// Number of parallel lanes.
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams {
            memory_kib: DEFAULT_MEMORY_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
        }
    }
}

impl KdfParams {
    /// The weakest settings accepted (OWASP's minimum); also what every format version 1 file uses.
    pub const MINIMUM: KdfParams = KdfParams {
        memory_kib: MIN_MEMORY_KIB,
        iterations: MIN_ITERATIONS,
        parallelism: MIN_PARALLELISM,
    };

    /// The FIPS profile: PBKDF2-HMAC-SHA256 (FIPS-approved, but not memory-hard), marked by zero memory and lanes.
    pub const FIPS: KdfParams = KdfParams {
        memory_kib: 0,
        iterations: FIPS_ITERATIONS,
        parallelism: 0,
    };

    /// True for PBKDF2 settings, which put the whole database on FIPS-approved algorithms.
    pub fn is_fips(&self) -> bool {
        self.memory_kib == 0 && self.parallelism == 0
    }

    /// Fail unless the settings are at least the safe minimum and below the abuse limits.
    pub fn validate(&self) -> Result<(), VathiDbError> {
        let min = KdfParams::MINIMUM;
        let bad = |what: &str| Err(VathiDbError::InvalidKdf(what.into()));
        if self.is_fips() {
            return match (FIPS_ITERATIONS..=MAX_FIPS_ITERATIONS).contains(&self.iterations) {
                true => Ok(()),
                false => bad("PBKDF2 iterations out of range"),
            };
        }
        if !(min.memory_kib..=MAX_MEMORY_KIB).contains(&self.memory_kib) {
            return bad("memory_kib out of range");
        }
        if !(min.iterations..=MAX_ITERATIONS).contains(&self.iterations) {
            return bad("iterations out of range");
        }
        if !(min.parallelism..=MAX_PARALLELISM).contains(&self.parallelism) {
            return bad("parallelism out of range");
        }
        if u64::from(self.memory_kib) * u64::from(self.iterations) > MAX_WORK_KIB {
            return bad("memory_kib times iterations too large");
        }
        Ok(())
    }

    /// Canonical text covered by the header tag.
    pub fn label(&self) -> String {
        let (m, t, p) = (self.memory_kib, self.iterations, self.parallelism);
        match self.is_fips() {
            true => format!("pbkdf2-sha256:i={t}"),
            false => format!("argon2id:m={m},t={t},p={p}"),
        }
    }

    pub(crate) fn argon2(&self) -> Result<Argon2<'static>, VathiDbError> {
        self.validate()?;
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| VathiDbError::InvalidKdf("rejected by argon2".into()))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_minimum_are_valid() {
        let d = KdfParams::default();
        assert!(d.validate().is_ok());
        assert_eq!((d.memory_kib, d.iterations, d.parallelism), (262144, 3, 4));
        let m = KdfParams::MINIMUM;
        assert!(m.validate().is_ok());
        assert_eq!((m.memory_kib, m.iterations, m.parallelism), (19456, 2, 1));
    }

    #[test]
    fn weaker_or_abusive_settings_are_rejected() {
        let weak = KdfParams {
            memory_kib: 1024,
            ..KdfParams::MINIMUM
        };
        let huge = KdfParams {
            memory_kib: u32::MAX,
            ..Default::default()
        };
        let costly = KdfParams {
            memory_kib: MAX_MEMORY_KIB,
            iterations: 3,
            ..KdfParams::MINIMUM
        };
        let largest = KdfParams {
            memory_kib: MAX_MEMORY_KIB,
            iterations: 2,
            parallelism: MAX_PARALLELISM,
        };
        assert!(weak.validate().is_err());
        assert!(huge.validate().is_err());
        assert!(costly.validate().is_err());
        assert!(largest.validate().is_ok());
        assert!(KdfParams::default().validate().is_ok());
    }
}
