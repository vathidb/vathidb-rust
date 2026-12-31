//! For any two values, comparing encoded index keys must agree with comparing the values.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vathidb::index::{Direction, KeyValue, encode_key};

/// Build one value from the input; the first byte picks the type.
fn value(data: &mut &[u8]) -> Option<KeyValue> {
    let (&tag, rest) = data.split_first()?;
    *data = rest;
    let take = |data: &mut &[u8], n: usize| -> Option<Vec<u8>> {
        let n = n.min(data.len());
        let (head, tail) = data.split_at(n);
        *data = tail;
        Some(head.to_vec())
    };
    Some(match tag % 6 {
        0 => KeyValue::Null,
        1 => KeyValue::Bool(tag & 0x80 != 0),
        2 => KeyValue::Int(i64::from_le_bytes(take(data, 8)?.try_into().ok()?)),
        3 => {
            let f = f64::from_le_bytes(take(data, 8)?.try_into().ok()?);
            if f.is_nan() {
                return None;
            }
            KeyValue::Float(f)
        }
        4 => {
            KeyValue::Text(String::from_utf8_lossy(&take(data, (tag >> 3) as usize)?).into_owned())
        }
        _ => KeyValue::Bytes(take(data, (tag >> 3) as usize)?),
    })
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let (Some(a), Some(b)) = (value(&mut data), value(&mut data)) else {
        return;
    };
    let ka = encode_key(&[(a.clone(), Direction::Ascending)]).unwrap();
    let kb = encode_key(&[(b.clone(), Direction::Ascending)]).unwrap();
    assert_eq!(ka.cmp(&kb), a.compare(&b), "{a:?} vs {b:?}");
});
