//! Cryptography costs: one encryption layer against two, per-record keys, signatures, Argon2id.

use std::hint::black_box;

use vathidb::KdfParams;
use vathidb::crypto::{self, Key};
use vathidb::signing::{self, Identity, Level, pq, slh};

use crate::stats::{Row, measure};

const SIZES: [usize; 3] = [100, 1024, 16 * 1024];
const AAD: &[u8] = b"vathidb bench record";

pub fn run(quick: bool) -> Vec<Row> {
    let n = if quick { 50 } else { 1000 };
    // Fresh random keys, salts and passwords each run: timings don't depend on the values.
    let key = Key::from_bytes(crypto::random_bytes());
    let mut rows = Vec::new();
    for size in SIZES {
        let msg = vec![0x5a; size];
        let one = crypto::encrypt(&key, &msg, AAD).expect("encrypt");
        let two = crypto::encrypt_layered(&key, &msg, AAD).expect("encrypt");
        rows.push(row(
            "encrypt",
            "aes-256-gcm",
            size,
            measure(n, |_| {
                crypto::encrypt(&key, &msg, AAD).expect("encrypt");
            }),
        ));
        rows.push(row(
            "encrypt",
            "layered",
            size,
            measure(n, |_| {
                crypto::encrypt_layered(&key, &msg, AAD).expect("encrypt");
            }),
        ));
        rows.push(row(
            "decrypt",
            "aes-256-gcm",
            size,
            measure(n, |_| {
                crypto::decrypt(&key, &one, AAD).expect("decrypt");
            }),
        ));
        rows.push(row(
            "decrypt",
            "layered",
            size,
            measure(n, |_| {
                crypto::decrypt_layered(&key, &two, AAD).expect("decrypt");
            }),
        ));
    }
    rows.push(row(
        "keys",
        "record subkey (hkdf)",
        32,
        measure(n, |i| {
            key.subkey(&i.to_le_bytes()).expect("subkey");
        }),
    ));
    rows.extend(signatures(quick));
    let argon = KdfParams::default();
    rows.push(row(
        "keys",
        "argon2id default",
        32,
        measure(if quick { 1 } else { 3 }, |_| {
            let (password, salt) = (crypto::random_bytes::<24>(), crypto::random_bytes::<16>());
            crypto::password_key(&password, &salt, &argon).expect("argon2id");
        }),
    ));
    rows
}

fn signatures(quick: bool) -> Vec<Row> {
    let (fast, slow) = if quick { (20, 2) } else { (500, 10) };
    let msg = b"a record signed by Pooja Gosika";
    let id = Identity::from_bytes(&crypto::random_bytes::<32>());
    let ed = id.sign(msg);
    let mut rows = vec![
        row(
            "sign",
            "ed25519",
            64,
            measure(fast, |_| {
                black_box(id.sign(msg));
            }),
        ),
        row(
            "verify",
            "ed25519",
            64,
            measure(fast, |_| {
                assert!(signing::verify(&id.public_key(), msg, &ed));
            }),
        ),
    ];
    // Both levels: High is the default for new databases, Standard for older ones.
    for level in [Level::High, Level::Standard] {
        rows.extend(post_quantum(level, fast, slow));
    }
    rows
}

/// Sign and verify rows for one level's ML-DSA and SLH-DSA.
fn post_quantum(level: Level, fast: usize, slow: usize) -> Vec<Row> {
    let (msg, ctx) = (b"a record signed by Pooja Gosika", b"vathidb bench");
    let pq_key = pq::PqKey::at_level(&crypto::random_bytes::<32>(), level);
    let pq_sig = pq_key.sign(msg, ctx);
    let slh_key = slh::SlhKey::at_level(&crypto::random_bytes::<32>(), level);
    let slh_sig = slh_key.sign(msg, ctx);
    let (ml, sl) = (level.ml_dsa(), level.slh_dsa());
    vec![
        row(
            "sign",
            ml,
            pq_sig.len(),
            measure(fast / 5, |_| {
                black_box(pq_key.sign(msg, ctx));
            }),
        ),
        row(
            "verify",
            ml,
            pq_sig.len(),
            measure(fast / 5, |_| {
                assert!(pq::verify(&pq_key.public_key(), msg, &pq_sig, ctx));
            }),
        ),
        row(
            "sign",
            sl,
            slh_sig.len(),
            measure(slow, |_| {
                black_box(slh_key.sign(msg, ctx));
            }),
        ),
        row(
            "verify",
            sl,
            slh_sig.len(),
            measure(fast / 5, |_| {
                assert!(slh::verify(&slh_key.public_key(), msg, &slh_sig, ctx));
            }),
        ),
    ]
}

fn row(group: &'static str, name: &str, bytes: usize, samples: Vec<std::time::Duration>) -> Row {
    Row {
        group,
        name: name.into(),
        bytes,
        samples,
    }
}
