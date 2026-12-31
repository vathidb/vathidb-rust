//! Timing check: do wrong tags fail in the same time wherever they differ?
//! A Welch t-test (as in dudect) compares tags wrong in their first byte with tags wrong in their
//! last byte. |t| above 10 means timing depends on where the secret differs. Run it in release:
//! `cargo run --release --example timing_check`.

use std::hint::black_box;
use std::time::Instant;
use vathidb::crypto::{Key, decrypt, encrypt, mac, mac_verify};

const SAMPLES: usize = 200_000;
const LIMIT: f64 = 10.0;

/// Time `run(class)` for randomly interleaved classes and return Welch's t.
fn welch_t(mut run: impl FnMut(bool)) -> f64 {
    let (mut times, mut seed) = ([Vec::new(), Vec::new()], 0x9e37_79b9_7f4a_7c15u64);
    for _ in 0..SAMPLES {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let class = seed & 1 == 1;
        let start = Instant::now();
        run(class);
        times[class as usize].push(start.elapsed().as_nanos() as f64);
    }
    let [a, b] = times.map(|mut t| {
        // Drop the slowest tenth: interrupts and page faults, not the code under test.
        t.sort_by(f64::total_cmp);
        t.truncate(t.len() * 9 / 10);
        let mean = t.iter().sum::<f64>() / t.len() as f64;
        let var = t.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (t.len() - 1) as f64;
        (mean, var / t.len() as f64)
    });
    (a.0 - b.0) / (a.1 + b.1).sqrt()
}

/// A copy of `good` with its first or last byte changed.
fn wrong(good: &[u8], last: bool) -> Vec<u8> {
    let mut bad = good.to_vec();
    let i = if last { bad.len() - 1 } else { 0 };
    bad[i] ^= 1;
    bad
}

fn main() {
    let key = [7u8; 32];
    let tag = mac(&key, b"Pooja Gosika").expect("mac");
    let tags = [wrong(&tag, false), wrong(&tag, true)];
    let mac_t = welch_t(|c| {
        let _ = black_box(mac_verify(
            &key,
            b"Pooja Gosika",
            black_box(&tags[c as usize]),
        ));
    });

    let aes = Key::from_bytes(key);
    let sealed = encrypt(&aes, b"Pooja Gosika", b"").expect("encrypt");
    let boxes = [wrong(&sealed, false), wrong(&sealed, true)];
    let aead_t = welch_t(|c| {
        let _ = black_box(decrypt(&aes, black_box(&boxes[c as usize]), b""));
    });

    let mut failed = false;
    for (name, t) in [("HMAC tag check", mac_t), ("AES-GCM tag check", aead_t)] {
        let ok = t.abs() < LIMIT;
        failed |= !ok;
        println!("{} {name}: t = {t:.2}", if ok { "pass" } else { "FAIL" });
    }
    std::process::exit(failed as i32);
}
