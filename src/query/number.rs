//! Exact order of JSON numbers: whole numbers compare as integers, so values above 2^53 that
//! a float can't tell apart still sort and filter correctly.

use std::cmp::Ordering;

use serde_json::Number;

/// Beyond this, every float is a whole number far outside the range of JSON integers.
const FAR: f64 = 1e20;

/// The number as an integer, if JSON holds it as one (i64 or u64).
fn whole(n: &Number) -> Option<i128> {
    n.as_i64()
        .map(i128::from)
        .or_else(|| n.as_u64().map(i128::from))
}

/// Order two numbers exactly; `None` only for a float that is not a number.
pub fn cmp(x: &Number, y: &Number) -> Option<Ordering> {
    match (whole(x), whole(y)) {
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        (Some(a), None) => cmp_whole_float(a, y.as_f64()?),
        (None, Some(b)) => cmp_whole_float(b, x.as_f64()?).map(Ordering::reverse),
        (None, None) => x.as_f64()?.partial_cmp(&y.as_f64()?),
    }
}

/// Order an integer against a float without rounding the integer.
fn cmp_whole_float(a: i128, f: f64) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    if f.abs() > FAR {
        return Some(if f > 0.0 {
            Ordering::Less
        } else {
            Ordering::Greater
        });
    }
    // A float below 1e20 truncates to an exact i128.
    let t = f.trunc();
    (a, 0.0).partial_cmp(&(t as i128, f - t))
}

/// A key that equal numbers share, so 1 matches 1.0 and 2^53 + 1 does not match 2^53.
pub fn key(n: &Number) -> Option<String> {
    if let Some(a) = whole(n) {
        return Some(a.to_string());
    }
    let f = n.as_f64()?;
    if f.fract() == 0.0 && f.abs() <= FAR {
        return Some((f as i128).to_string());
    }
    Some(format!("{}", f + 0.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn n(v: serde_json::Value) -> Number {
        v.as_number().unwrap().clone()
    }

    #[test]
    fn whole_numbers_above_2_53_keep_their_order() {
        let (a, b) = (n(json!(9007199254740992u64)), n(json!(9007199254740993u64)));
        assert_eq!(cmp(&a, &b), Some(Ordering::Less));
        assert_eq!(
            cmp(&n(json!(u64::MAX)), &n(json!(i64::MIN))),
            Some(Ordering::Greater)
        );
    }

    #[test]
    fn integers_and_floats_compare_exactly() {
        assert_eq!(cmp(&n(json!(1)), &n(json!(1.0))), Some(Ordering::Equal));
        assert_eq!(cmp(&n(json!(2)), &n(json!(1.5))), Some(Ordering::Greater));
        assert_eq!(cmp(&n(json!(-2)), &n(json!(-1.5))), Some(Ordering::Less));
        let big = n(json!(9007199254740993u64));
        assert_eq!(
            cmp(&big, &n(json!(9007199254740992.0))),
            Some(Ordering::Greater)
        );
        assert_eq!(cmp(&n(json!(1.5e300)), &big), Some(Ordering::Greater));
    }

    #[test]
    fn keys_match_equal_values_only() {
        assert_eq!(key(&n(json!(1))), key(&n(json!(1.0))));
        assert_eq!(key(&n(json!(0))), key(&n(json!(-0.0))));
        let (a, b) = (n(json!(9007199254740992u64)), n(json!(9007199254740993u64)));
        assert_ne!(key(&a), key(&b));
    }
}
