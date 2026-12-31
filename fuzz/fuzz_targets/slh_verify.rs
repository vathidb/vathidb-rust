//! SLH-DSA verification at either level on arbitrary keys, messages and signatures must never
//! panic. The first byte picks the level, so both parameter sets get inputs of their sizes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vathidb::signing::{Level, slh};

fuzz_target!(|data: &[u8]| {
    let Some((&pick, data)) = data.split_first() else {
        return;
    };
    let level = Level::ALL[usize::from(pick) % Level::ALL.len()];
    let (key_len, sig_len) = (slh::public_key_len(level), slh::signature_len(level));
    if data.len() < key_len + sig_len {
        let _ = slh::verify(data, data, data, data);
        return;
    }
    let (key, rest) = data.split_at(key_len);
    let (sig, msg) = rest.split_at(sig_len);
    let _ = slh::verify(key, msg, sig, b"vathidb record v1");
});
