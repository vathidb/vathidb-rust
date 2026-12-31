//! Cosignatures and witness keys read from the network must never panic, and what decodes
//! must encode back to the same thing.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vathidb::witness::{Cosignature, decode_key, encode_key};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(cosig) = Cosignature::decode(text) {
        assert_eq!(Cosignature::decode(&cosig.encode()).unwrap(), cosig);
    }
    if let Ok(key) = decode_key(text) {
        assert_eq!(decode_key(&encode_key(&key)).unwrap(), key);
    }
});
