//! Signature checks on arbitrary keys, messages and signatures must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 96 {
        return;
    }
    let (pk, rest) = data.split_at(32);
    let (sig, msg) = rest.split_at(64);
    let pk: [u8; 32] = pk.try_into().unwrap();
    let sig: [u8; 64] = sig.try_into().unwrap();
    let _ = vathidb::signing::verify(&pk, msg, &sig);
});
