//! Recovery keys: 256 random bits written down offline, a second way to unlock a database.

use zeroize::Zeroizing;

use super::secret::Secret256;
use crate::VathiDbError;

/// A recovery key. Shown once as 64 hex digits in groups of four; wiped from memory when dropped.
pub struct RecoveryKey(Secret256);

impl zeroize::ZeroizeOnDrop for RecoveryKey {}

/// Never prints the key, so an error that carries one can be logged.
impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

impl RecoveryKey {
    /// A new random recovery key.
    pub fn generate() -> Self {
        RecoveryKey(Secret256::generate())
    }

    /// Read a recovery key as written down; dashes and spaces are ignored.
    pub fn parse(text: &str) -> Result<Self, VathiDbError> {
        // Room for the whole text first, so growing never leaves a copy behind unwiped.
        let mut hex = Zeroizing::new(String::with_capacity(text.len()));
        text.chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .for_each(|c| hex.push(c.to_ascii_lowercase()));
        Secret256::from_hex(&hex).map(RecoveryKey).ok_or_else(|| {
            VathiDbError::BadSecret("invalid recovery key: it has 64 hex digits".into())
        })
    }

    /// The key as text to write down: 16 groups of 4 hex digits.
    pub fn to_text(&self) -> Zeroizing<String> {
        let hex = self.0.to_hex();
        let groups: Vec<&str> = hex
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect();
        Zeroizing::new(groups.join("-"))
    }

    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
        RecoveryKey(Secret256::from_bytes(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        self.0.bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips_and_rejects_bad_input() {
        let k = RecoveryKey::generate();
        let text = k.to_text();
        assert_eq!(text.len(), 64 + 15);
        assert_eq!(RecoveryKey::parse(&text).unwrap().bytes(), k.bytes());
        assert!(RecoveryKey::parse("abcd").is_err());
        assert!(RecoveryKey::parse(&"zz".repeat(32)).is_err());
    }
}
