//! Hex decoding of arbitrary text must return a value or `None`, never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = vathidb::encoding::decode_hex::<32>(s);
        let _ = vathidb::encoding::decode_hex::<64>(s);
    }
});
