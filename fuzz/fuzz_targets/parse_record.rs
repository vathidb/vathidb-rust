//! Any JSON record must parse or fail cleanly, and hashing a parsed record must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vathidb::chain::Record;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = serde_json::from_slice::<Record>(data) {
        let _ = record.hash();
    }
});
