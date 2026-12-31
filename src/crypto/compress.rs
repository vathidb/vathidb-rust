//! Optional LZ4 compression of records before padding and encryption. A compressed record's
//! cipher label starts with `lz4+`, and the label is signed, so it can't be added or removed.

use zeroize::Zeroizing;

use crate::VathiDbError;

/// Start of the cipher label of a compressed record.
pub const PREFIX: &str = "lz4+";

/// LZ4 can't expand data more than this many times, so a larger stated size is refused.
const MAX_RATIO: usize = 255;

/// `data` compressed, with its length in front; the length is 32 bits, so more is refused.
pub fn compress(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    if u32::try_from(data.len()).is_err() {
        return Err(VathiDbError::TooLarge(format!(
            "a compressed record holds at most {} bytes, not {}",
            u32::MAX,
            data.len()
        )));
    }
    Ok(Zeroizing::new(lz4_flex::compress_prepend_size(data)))
}

/// Undo `compress`; a stated length LZ4 could never reach is refused before anything is
/// allocated.
pub fn decompress(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    let stated = data
        .get(..4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap_or_default()) as usize)
        .ok_or(VathiDbError::Decrypt)?;
    if stated > data.len().saturating_mul(MAX_RATIO) {
        return Err(VathiDbError::Decrypt);
    }
    lz4_flex::decompress_size_prepended(data)
        .map(Zeroizing::new)
        .map_err(|_| VathiDbError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_impossible_sizes() {
        let text = b"Pooja Gosika ".repeat(100);
        let packed = compress(&text).unwrap();
        assert!(packed.len() < text.len() / 5);
        assert_eq!(*decompress(&packed).unwrap(), text);
        let mut bomb = packed.to_vec();
        bomb[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decompress(&bomb).is_err());
        assert!(decompress(&[1, 2]).is_err());
    }
}
