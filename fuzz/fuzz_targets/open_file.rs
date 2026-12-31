//! Any database file contents, however malformed, must give an error, never a panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let path = std::env::temp_dir().join(format!("vathidb-fuzz-{}.json", std::process::id()));
    if std::fs::write(&path, data).is_ok() {
        let _ = vathidb::Store::open(&path, b"fuzz");
    }
});
