//! Kani proofs: for every input up to a size bound, these never panic and keep their promise.
//! Run with `cargo kani --lib`; normal builds leave this module out.

use crate::crypto::padding::{data_len, padded_len};

/// Every size gets room for the data and its marker, and costs at most double or 64 KiB more.
#[kani::proof]
fn padded_size_fits_and_is_bounded() {
    let len: usize = kani::any_where(|&l: &usize| l < 1 << 40);
    let size = padded_len(len);
    assert!(size > len);
    assert!(size >= 256 && (size <= 2 * (len + 1) || size == 256 || size <= len + 1 + 64 * 1024));
}

/// Unpadding any 12 bytes finds the marker and nothing but zeros after it, or refuses.
#[kani::proof]
#[kani::unwind(14)]
fn unpadding_finds_only_the_marker() {
    let data: [u8; 12] = kani::any();
    match data_len(&data) {
        Some(n) => assert!(data[n] == 0x80 && data[n + 1..].iter().all(|&b| b == 0)),
        None => assert!(data.iter().rev().find(|&&b| b != 0) != Some(&0x80)),
    }
}
