//! Order-preserving index keys: `memcmp` on encoded bytes matches the order of the values.
//!
//! Every encoded value is prefix-free, so compound keys are plain concatenations and a value's
//! keys form one contiguous byte range. Cross-type order: null < bool < number < text < bytes.

use std::cmp::Ordering;

use super::number;
use crate::VathiDbError;

const TAG_NULL: u8 = 0x05;
const TAG_FALSE: u8 = 0x10;
const TAG_TRUE: u8 = 0x11;
const TAG_NUMBER: u8 = 0x20;
const TAG_TEXT: u8 = 0x30;
const TAG_BYTES: u8 = 0x40;

/// A value that can be part of an index key.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyValue {
    /// Missing or null.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A whole number.
    Int(i64),
    /// A floating-point number; NaN is not allowed.
    Float(f64),
    /// UTF-8 text, ordered by code point.
    Text(String),
    /// Raw bytes, ordered bytewise.
    Bytes(Vec<u8>),
}

/// Sort direction of one key component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Smallest first.
    Ascending,
    /// Largest first.
    Descending,
}

impl KeyValue {
    /// The order keys must follow, defined directly on values (independent of the encoding).
    pub fn compare(&self, other: &Self) -> Ordering {
        use KeyValue::*;
        match (self, other) {
            (Int(a), Int(b)) => a.cmp(b),
            (Float(a), Float(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (Int(a), Float(b)) => number::cmp_int_float(*a, *b),
            (Float(a), Int(b)) => number::cmp_int_float(*b, *a).reverse(),
            (Bool(a), Bool(b)) => a.cmp(b),
            (Text(a), Text(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Bytes(a), Bytes(b)) => a.cmp(b),
            (a, b) => a.rank().cmp(&b.rank()),
        }
    }

    fn rank(&self) -> u8 {
        match self {
            KeyValue::Null => 0,
            KeyValue::Bool(_) => 1,
            KeyValue::Int(_) | KeyValue::Float(_) => 2,
            KeyValue::Text(_) => 3,
            KeyValue::Bytes(_) => 4,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), VathiDbError> {
        match self {
            KeyValue::Null => out.push(TAG_NULL),
            KeyValue::Bool(b) => out.push(if *b { TAG_TRUE } else { TAG_FALSE }),
            KeyValue::Int(i) => {
                out.push(TAG_NUMBER);
                number::encode_int(*i, out);
            }
            KeyValue::Float(f) => {
                out.push(TAG_NUMBER);
                number::encode_float(*f, out)?;
            }
            KeyValue::Text(s) => escaped(TAG_TEXT, s.as_bytes(), out),
            KeyValue::Bytes(b) => escaped(TAG_BYTES, b, out),
        }
        Ok(())
    }
}

/// `0x00` becomes `0x00 0xFF`, and `0x00 0x00` ends the value, so shorter values sort first.
fn escaped(tag: u8, bytes: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    for &b in bytes {
        out.push(b);
        if b == 0 {
            out.push(0xFF);
        }
    }
    out.extend([0, 0]);
}

/// Encode a compound key; descending components have every byte inverted.
pub fn encode_key(parts: &[(KeyValue, Direction)]) -> Result<Vec<u8>, VathiDbError> {
    let mut out = Vec::new();
    for (value, direction) in parts {
        let start = out.len();
        value.encode_into(&mut out)?;
        if *direction == Direction::Descending {
            out[start..].iter_mut().for_each(|b| *b = !*b);
        }
    }
    Ok(out)
}

/// Make a key unique by appending the record ID (fixed width, big-endian).
pub fn with_record_id(mut key: Vec<u8>, record_id: u64) -> Vec<u8> {
    key.extend(record_id.to_be_bytes());
    key
}

/// The first key after every key that starts with `prefix`, or `None` if there is none.
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last != 0xFF {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}
