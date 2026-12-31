//! Order-preserving index keys: byte order must equal value order, for every pair of values.

use std::cmp::Ordering;

use proptest::prelude::*;
use vathidb::VathiDbError;
use vathidb::index::{Direction, KeyValue, encode_key, prefix_end, with_record_id};

use Direction::{Ascending, Descending};

fn enc(v: &KeyValue) -> Vec<u8> {
    encode_key(&[(v.clone(), Ascending)]).unwrap()
}

/// Floats that hit the hard cases: zero signs, infinities, subnormals, 2^53 and 2^63 edges.
fn tricky_float() -> impl Strategy<Value = f64> {
    prop_oneof![
        Just(0.0),
        Just(-0.0),
        Just(f64::INFINITY),
        Just(f64::NEG_INFINITY),
        Just(f64::MIN_POSITIVE),
        Just(-f64::MIN_POSITIVE),
        Just(5e-324),
        Just(9_007_199_254_740_992.0),
        Just(9_223_372_036_854_775_808.0),
        Just(-9_223_372_036_854_775_808.0),
        Just(f64::MAX),
        any::<f64>().prop_filter("NaN is not a key", |f| !f.is_nan()),
        (-1000i32..1000).prop_map(|i| i as f64 + 0.5),
    ]
}

fn tricky_int() -> impl Strategy<Value = i64> {
    prop_oneof![
        Just(0),
        Just(i64::MIN),
        Just(i64::MAX),
        Just(9_007_199_254_740_993),
        Just(-9_007_199_254_740_993),
        -1000i64..1000,
        any::<i64>(),
    ]
}

fn value() -> impl Strategy<Value = KeyValue> {
    prop_oneof![
        Just(KeyValue::Null),
        any::<bool>().prop_map(KeyValue::Bool),
        tricky_int().prop_map(KeyValue::Int),
        tricky_float().prop_map(KeyValue::Float),
        ".{0,6}".prop_map(KeyValue::Text),
        "[\\x00\\x01a]{0,5}".prop_map(KeyValue::Text),
        prop::collection::vec(prop_oneof![Just(0u8), Just(255u8), any::<u8>()], 0..6)
            .prop_map(KeyValue::Bytes),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    #[test]
    fn byte_order_equals_value_order(a in value(), b in value()) {
        prop_assert_eq!(enc(&a).cmp(&enc(&b)), a.compare(&b), "{:?} vs {:?}", a, b);
    }

    #[test]
    fn descending_reverses_order(a in value(), b in value()) {
        let da = encode_key(&[(a.clone(), Descending)]).unwrap();
        let db = encode_key(&[(b.clone(), Descending)]).unwrap();
        prop_assert_eq!(da.cmp(&db), a.compare(&b).reverse());
    }

    #[test]
    fn compound_keys_order_field_by_field(a in value(), b in value(), c in value(), d in value()) {
        let k1 = encode_key(&[(a.clone(), Ascending), (b.clone(), Descending)]).unwrap();
        let k2 = encode_key(&[(c.clone(), Ascending), (d.clone(), Descending)]).unwrap();
        let expected = a.compare(&c).then(b.compare(&d).reverse());
        prop_assert_eq!(k1.cmp(&k2), expected);
    }

    #[test]
    fn no_encoding_is_a_proper_prefix_of_another(a in value(), b in value()) {
        let (ea, eb) = (enc(&a), enc(&b));
        prop_assert!(ea == eb || !eb.starts_with(&ea));
    }

    #[test]
    fn a_values_keys_form_one_range(a in value(), b in value(), rid in any::<u64>()) {
        let start = enc(&a);
        let end = prefix_end(&start);
        let inside = |k: &[u8]| k >= &start[..] && end.as_deref().is_none_or(|e| k < e);
        prop_assert!(inside(&with_record_id(start.clone(), rid)));
        if a.compare(&b) != Ordering::Equal {
            prop_assert!(!inside(&with_record_id(enc(&b), rid)));
        }
    }
}

#[test]
fn equal_numbers_of_different_types_are_the_same_key() {
    assert_eq!(enc(&KeyValue::Int(42)), enc(&KeyValue::Float(42.0)));
    assert_eq!(enc(&KeyValue::Float(0.0)), enc(&KeyValue::Float(-0.0)));
    assert_eq!(enc(&KeyValue::Int(0)), enc(&KeyValue::Float(-0.0)));
}

#[test]
fn large_integers_are_not_rounded() {
    // 2^53 + 1 has no exact float, so it must sort strictly above the float 2^53.
    let int = KeyValue::Int(9_007_199_254_740_993);
    let float = KeyValue::Float(9_007_199_254_740_992.0);
    assert!(enc(&int) > enc(&float));
}

#[test]
fn nan_is_rejected() {
    let result = encode_key(&[(KeyValue::Float(f64::NAN), Ascending)]);
    assert!(matches!(result, Err(VathiDbError::InvalidKey(_))));
}

#[test]
fn cross_type_order() {
    let order = [
        KeyValue::Null,
        KeyValue::Bool(false),
        KeyValue::Bool(true),
        KeyValue::Float(f64::NEG_INFINITY),
        KeyValue::Int(-1),
        KeyValue::Int(0),
        KeyValue::Float(0.5),
        KeyValue::Int(1),
        KeyValue::Float(f64::INFINITY),
        KeyValue::Text(String::new()),
        KeyValue::Text("a".into()),
        KeyValue::Text("a\0".into()),
        KeyValue::Text("b".into()),
        KeyValue::Bytes(vec![]),
        KeyValue::Bytes(vec![0]),
    ];
    for pair in order.windows(2) {
        assert!(
            enc(&pair[0]) < enc(&pair[1]),
            "{:?} < {:?}",
            pair[0],
            pair[1]
        );
    }
}
