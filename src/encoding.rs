//! Hex helpers for fixed-size byte arrays, and the CRC-32 that frames log entries.

pub mod base64;
// Building blocks for tests and tools, not a stable part of the API.
#[doc(hidden)]
pub mod crc32;

/// True if `s` holds only lower-case hex digits, the one form the file uses.
pub fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decode lower-case hex into exactly `N` bytes, or `None` if it is malformed.
pub fn decode_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    is_lower_hex(s).then_some(())?;
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// A decimal number in its one spelling: ASCII digits, no sign, no leading zero.
pub fn parse_decimal<T: std::str::FromStr>(s: &str) -> Option<T> {
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let canonical = digits && (s == "0" || !s.starts_with('0'));
    canonical.then(|| s.parse().ok()).flatten()
}

/// Decode lower-case hex of any even length, or `None` if it is malformed.
pub fn decode_hex_vec(s: &str) -> Option<Vec<u8>> {
    is_lower_hex(s).then(|| hex::decode(s).ok()).flatten()
}

/// Hex-encode a list of 32-byte public keys.
pub fn encode_keys(keys: &[[u8; 32]]) -> Vec<String> {
    keys.iter().map(hex::encode).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_have_one_spelling() {
        assert_eq!(parse_decimal::<u64>("0"), Some(0));
        assert_eq!(parse_decimal::<u64>("120"), Some(120));
        for bad in ["", "00", "012", "-1", "+1", "1a", " 1"] {
            assert_eq!(parse_decimal::<u64>(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn decodes_exact_length_only() {
        assert_eq!(decode_hex::<2>("abcd"), Some([0xab, 0xcd]));
        assert_eq!(decode_hex::<2>("ab"), None);
        assert_eq!(decode_hex::<2>("zzzz"), None);
        assert_eq!(decode_hex::<2>("ABCD"), None);
        assert_eq!(decode_hex_vec("abc"), None);
        assert_eq!(decode_hex_vec("aB"), None);
        assert_eq!(decode_hex_vec("ab01"), Some(vec![0xab, 0x01]));
    }
}
