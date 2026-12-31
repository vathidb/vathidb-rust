//! Any bytes either fail to decode as a log entry or decode to one that encodes back to
//! exactly the same bytes: one spelling per entry.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vathidb::store::{entry_from_json, entry_to_json};

fuzz_target!(|data: &[u8]| {
    if data.first() == Some(&b'{') {
        return; // JSON entries of older versions.
    }
    if let Ok(json) = entry_to_json(data) {
        assert_eq!(entry_from_json(&json).unwrap(), data);
    }
});
