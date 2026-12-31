//! Speed of the main operations: `cargo bench`.

use std::path::PathBuf;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use vathidb::Store;

const PASSWORD: &[u8] = b"Tq8-vexed-Lunar-orbit-51";

fn path(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vathidb-bench-{name}-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// A store with `n` one-kilobyte records.
fn filled(name: &str, n: usize) -> Store {
    let mut s = Store::open(path(name), PASSWORD).unwrap();
    let me = s.owner_identity();
    for _ in 0..n {
        s.put(&me, &[7u8; 1024]).unwrap();
    }
    s
}

/// Argon2id with the default settings: the cost paid once per open and per password guess.
fn open_new(c: &mut Criterion) {
    let p = path("open");
    c.bench_function("open (Argon2id key derivation)", |b| {
        b.iter(|| Store::open(&p, PASSWORD).unwrap())
    });
}

/// Encrypt, sign, chain and save one 1 KiB record into a store that already has 100.
fn put(c: &mut Criterion) {
    c.bench_function("put 1 KiB record (100 existing)", |b| {
        b.iter_batched(
            || {
                let s = filled("put", 100);
                let me = s.owner_identity();
                (s, me)
            },
            |(mut s, me)| s.put(&me, &[1u8; 1024]).unwrap(),
            BatchSize::LargeInput,
        )
    });
}

/// Decrypt one record.
fn get(c: &mut Criterion) {
    let s = filled("get", 100);
    c.bench_function("get 1 KiB record", |b| b.iter(|| s.get(50).unwrap()));
}

/// Check every hash link, signature and signer.
fn verify(c: &mut Criterion) {
    let s = filled("verify", 1000);
    c.bench_function("verify chain of 1000 records", |b| {
        b.iter(|| s.verify().unwrap())
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = open_new, put, get, verify
}
criterion_main!(benches);
