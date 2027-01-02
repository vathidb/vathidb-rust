//! The primitives of the binary entry format. Each value has exactly one encoding: integers
//! are fixed-width little-endian, byte strings carry a 4-byte length, an option is a 0 or 1
//! byte, and hex text is stored as the bytes it spells. Anything else is refused.

use crate::VathiDbError;
use crate::encoding::is_lower_hex;

fn bad() -> VathiDbError {
    VathiDbError::Corrupt(0)
}

/// Builds one encoded entry.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.0.extend(v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.0.extend(v.to_le_bytes());
    }

    pub fn bytes(&mut self, v: &[u8]) -> Result<(), VathiDbError> {
        self.u32(u32::try_from(v.len()).map_err(|_| bad())?);
        self.0.extend(v);
        Ok(())
    }

    pub fn str(&mut self, v: &str) -> Result<(), VathiDbError> {
        self.bytes(v.as_bytes())
    }

    /// Lower-case hex text, stored as its bytes; any other spelling can't be stored.
    pub fn hex(&mut self, v: &str) -> Result<(), VathiDbError> {
        if !is_lower_hex(v) || !v.len().is_multiple_of(2) {
            return Err(bad());
        }
        // Decoded straight into the entry, so a large record is not held twice.
        let len = v.len() / 2;
        self.u32(u32::try_from(len).map_err(|_| bad())?);
        let start = self.0.len();
        self.0.resize(start + len, 0);
        hex::decode_to_slice(v, &mut self.0[start..]).map_err(|_| bad())
    }

    pub fn opt<T>(
        &mut self,
        v: Option<T>,
        put: impl FnOnce(&mut Self, T) -> Result<(), VathiDbError>,
    ) -> Result<(), VathiDbError> {
        match v {
            None => {
                self.u8(0);
                Ok(())
            }
            Some(v) => {
                self.u8(1);
                put(self, v)
            }
        }
    }
}

/// Reads one encoded entry; `finish` refuses bytes left over.
pub struct Reader<'a>(pub &'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], VathiDbError> {
        if n > self.0.len() {
            return Err(bad());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, VathiDbError> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, VathiDbError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| bad())?,
        ))
    }

    pub fn u64(&mut self) -> Result<u64, VathiDbError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| bad())?,
        ))
    }

    pub fn bytes(&mut self) -> Result<Vec<u8>, VathiDbError> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    pub fn str(&mut self) -> Result<String, VathiDbError> {
        String::from_utf8(self.bytes()?).map_err(|_| bad())
    }

    pub fn hex(&mut self) -> Result<String, VathiDbError> {
        Ok(hex::encode(self.bytes()?))
    }

    pub fn opt<T>(
        &mut self,
        get: impl FnOnce(&mut Self) -> Result<T, VathiDbError>,
    ) -> Result<Option<T>, VathiDbError> {
        match self.u8()? {
            0 => Ok(None),
            1 => get(self).map(Some),
            _ => Err(bad()),
        }
    }

    pub fn finish(self) -> Result<(), VathiDbError> {
        self.0.is_empty().then_some(()).ok_or_else(bad)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Reading a length-prefixed field from any 8 bytes never panics, and never returns more
    /// bytes than the input holds after the length.
    #[kani::proof]
    #[kani::unwind(10)]
    fn a_field_never_reads_past_its_input() {
        let input: [u8; 8] = kani::any();
        let mut r = Reader(&input);
        if let Ok(v) = r.bytes() {
            assert!(v.len() + 4 <= input.len());
            assert!(r.0.len() == input.len() - 4 - v.len());
        }
    }
}
