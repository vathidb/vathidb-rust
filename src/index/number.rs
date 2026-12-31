//! Exact, order-preserving encoding of numbers: integers and floats compare by mathematical value.

use std::cmp::Ordering;

use crate::VathiDbError;

const NEGATIVE: u8 = 0x01;
const ZERO: u8 = 0x02;
const POSITIVE: u8 = 0x03;

/// A number as `sign` and magnitude `mantissa × 2^(exponent − 63)`, with the mantissa's top bit set.
struct Exact {
    sign: Ordering,
    exponent: i32,
    mantissa: u64,
}

fn from_int(v: i64) -> Exact {
    let sign = v.cmp(&0);
    let m = v.unsigned_abs();
    normalize(sign, m, 0)
}

fn from_float(v: f64) -> Result<Exact, VathiDbError> {
    if v.is_nan() {
        return Err(VathiDbError::InvalidKey(
            "NaN cannot be an index key".into(),
        ));
    }
    let sign = if v == 0.0 {
        Ordering::Equal
    } else if v < 0.0 {
        Ordering::Less
    } else {
        Ordering::Greater
    };
    if v.is_infinite() {
        return Ok(Exact {
            sign,
            exponent: i32::MAX,
            mantissa: u64::MAX,
        });
    }
    let bits = v.to_bits();
    let biased = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1 << 52) - 1);
    // Subnormals have no implicit leading 1 and a fixed exponent.
    let (m, e) = match biased {
        0 => (fraction, -1074),
        _ => (fraction | (1 << 52), biased - 1075),
    };
    Ok(normalize(sign, m, e))
}

/// Shift the mantissa so its top bit is set; `value = m × 2^e`.
fn normalize(sign: Ordering, m: u64, e: i32) -> Exact {
    if m == 0 {
        return Exact {
            sign: Ordering::Equal,
            exponent: 0,
            mantissa: 0,
        };
    }
    let lz = m.leading_zeros() as i32;
    Exact {
        sign,
        exponent: e + 63 - lz,
        mantissa: m << lz,
    }
}

/// 11 bytes: sign class, then exponent and mantissa, inverted for negatives.
fn encode_exact(x: Exact, out: &mut Vec<u8>) {
    let exponent = match x.exponent {
        i32::MAX => u16::MAX,
        e => (e + 0x8000) as u16,
    };
    let (class, exponent, mantissa) = match x.sign {
        Ordering::Equal => (ZERO, 0, 0),
        Ordering::Greater => (POSITIVE, exponent, x.mantissa),
        Ordering::Less => (NEGATIVE, !exponent, !x.mantissa),
    };
    out.push(class);
    out.extend(exponent.to_be_bytes());
    out.extend(mantissa.to_be_bytes());
}

/// Append the encoding of an integer.
pub fn encode_int(v: i64, out: &mut Vec<u8>) {
    encode_exact(from_int(v), out);
}

/// Append the encoding of a float; NaN is rejected, `-0.0` equals `0.0`.
pub fn encode_float(v: f64, out: &mut Vec<u8>) -> Result<(), VathiDbError> {
    encode_exact(from_float(v)?, out);
    Ok(())
}

/// Exact comparison of an integer with a float, written independently of the encoding.
pub fn cmp_int_float(i: i64, f: f64) -> Ordering {
    const TWO_63: f64 = 9_223_372_036_854_775_808.0;
    if f >= TWO_63 {
        return Ordering::Less;
    }
    if f < -TWO_63 {
        return Ordering::Greater;
    }
    let whole = f.trunc();
    // |whole| < 2^63, so it converts to i64 exactly.
    match i.cmp(&(whole as i64)) {
        Ordering::Equal => 0.0f64.partial_cmp(&(f - whole)).unwrap_or(Ordering::Equal),
        o => o,
    }
}
