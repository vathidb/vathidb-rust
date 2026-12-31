//! Property tests: random inputs on stable Rust, complementing the nightly fuzz targets.

mod common;

use common::{PASSWORD, tmp};
use proptest::prelude::*;

proptest! {
    // Each case derives an Argon2id key, so keep the count modest.
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Whatever bytes go in come back out unchanged.
    #[test]
    fn any_data_round_trips(records in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..512), 1..4)) {
        let path = tmp("prop-roundtrip");
        let mut s = common::open(&path, PASSWORD).unwrap();
        let me = s.owner_identity();
        for r in &records {
            s.put(&me, r).unwrap();
        }
        let s = common::open(&path, PASSWORD).unwrap();
        for (i, r) in records.iter().enumerate() {
            prop_assert_eq!(&*s.get(i as u64).unwrap(), r);
        }
    }

    /// Changing any single byte of the file is rejected, or opens an unmodified committed state.
    #[test]
    fn any_single_byte_change_is_caught_or_harmless(position in any::<prop::sample::Index>(), new_byte in any::<u8>()) {
        let path = tmp("prop-tamper");
        let mut s = common::open(&path, PASSWORD).unwrap();
        let me = s.owner_identity();
        s.put(&me, b"first").unwrap();
        s.put(&me, b"second").unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        let i = position.index(bytes.len());
        prop_assume!(bytes[i] != new_byte);
        bytes[i] = new_byte;
        std::fs::write(&path, &bytes).unwrap();
        if let Ok(s) = common::open(&path, PASSWORD) {
            // It may fall back to an earlier commit, but whatever opens must be original data.
            let original: [&[u8]; 2] = [b"first", b"second"];
            prop_assert!(s.len() <= 2);
            for (i, want) in original.iter().enumerate().take(s.len()) {
                prop_assert_eq!(&*s.get(i as u64).unwrap(), *want);
            }
        }
    }
}
