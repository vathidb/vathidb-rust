//! Padding hides exact sizes: each record's plaintext is rounded up to a fixed size step
//! (ISO/IEC 7816-4: a `0x80` byte, then zeros), so the file shows only which step it is in.

use zeroize::Zeroizing;

use crate::VathiDbError;

/// Smallest padded size; every record up to 255 bytes looks the same.
const MIN_SIZE: usize = 256;
/// Above this, sizes grow in steps of this much instead of doubling.
const LARGE_STEP: usize = 64 * 1024;

/// Padded size for `len` bytes of data: a power of two from 256 bytes to 64 KiB, then a
/// multiple of 64 KiB, so the padding costs at most half (small) or 64 KiB (large).
pub fn padded_len(len: usize) -> usize {
    let needed = len + 1;
    if needed <= LARGE_STEP {
        needed.next_power_of_two().max(MIN_SIZE)
    } else {
        needed.div_ceil(LARGE_STEP) * LARGE_STEP
    }
}

/// `data`, then `0x80`, then zeros up to the padded size.
pub fn pad(data: &[u8]) -> Zeroizing<Vec<u8>> {
    pad_at_least(data, 0)
}

/// `pad`, but never smaller than `min` bytes.
pub fn pad_at_least(data: &[u8], min: usize) -> Zeroizing<Vec<u8>> {
    let size = padded_len(data.len()).max(min);
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(size, 0);
    out
}

/// Remove the padding added by `pad`.
pub fn unpad(mut data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
    let end = data_len(&data).ok_or(VathiDbError::Decrypt)?;
    data.truncate(end);
    Ok(data)
}

/// Length of the data before the padding: the last non-zero byte must be the `0x80` marker.
pub(crate) fn data_len(padded: &[u8]) -> Option<usize> {
    let end = padded.iter().rposition(|&b| b != 0)?;
    (padded[end] == 0x80).then_some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_round_up_to_steps_and_data_round_trips() {
        assert_eq!(padded_len(0), 256);
        assert_eq!(padded_len(255), 256);
        assert_eq!(padded_len(256), 512);
        assert_eq!(padded_len(LARGE_STEP), 2 * LARGE_STEP);
        // The step itself, as a number, so a changed constant is caught.
        assert_eq!(padded_len(65_535), 65_536);
        assert_eq!(padded_len(65_536), 131_072);
        for data in [&b""[..], b"x", b"ends with zero\0", &[0x80; 300]] {
            let padded = pad(data);
            assert_eq!(padded.len(), padded_len(data.len()));
            assert_eq!(&*unpad(padded).unwrap(), data);
        }
        assert!(unpad(Zeroizing::new(vec![0; 16])).is_err());
        assert!(unpad(Zeroizing::new(vec![1, 0, 0])).is_err());
    }
}
