//! What post-quantum signing costs per record: one record per commit, batches where every record
//! has its own ML-DSA-65 signature, and batches sharing one seal per author.
//! Run in release: `cargo run --release --example pq_cost`.

use std::time::Instant;
use vathidb::signing::Identity;
use vathidb::{KdfParams, Store, VathiDbError};

const RECORDS: usize = 1_000;
const BATCH: usize = 100;
const PASSWORD: &[u8] = b"Pooja-Gosika-strong-88";

/// Write `RECORDS` 100-byte records `per_commit` at a time; returns records per second and file
/// bytes per record.
fn run(name: &str, per_commit: usize, strict: bool) -> Result<(f64, f64), VathiDbError> {
    let path = std::env::temp_dir().join(format!("vathidb-pq-cost-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::options()
        .kdf(KdfParams::MINIMUM)
        .strict_signing(strict)
        .open(&path, PASSWORD)?;
    let me: Identity = store.owner_identity();
    let empty = std::fs::metadata(&path).map_or(0, |m| m.len());
    let data = [7u8; 100];
    let start = Instant::now();
    for _ in 0..RECORDS / per_commit {
        if per_commit == 1 {
            store.put(&me, &data)?;
        } else {
            store.batch(|b| (0..per_commit).try_for_each(|_| b.put(&me, &data).map(drop)))?;
        }
    }
    let rate = RECORDS as f64 / start.elapsed().as_secs_f64();
    let size = std::fs::metadata(&path)?.len().saturating_sub(empty) as f64 / RECORDS as f64;
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    let checkpoint = vathidb::store::checkpoint_path(&path);
    for p in [path.clone(), lock.into(), checkpoint] {
        let _ = std::fs::remove_file(p);
    }
    Ok((rate, size))
}

fn main() -> Result<(), VathiDbError> {
    let runs = [
        ("One record per commit", 1, false),
        ("Batches of 100, every record signed", BATCH, true),
        ("Batches of 100, one seal per batch", BATCH, false),
    ];
    println!("| Write pattern | Records per second | File bytes per record |");
    println!("| --- | --- | --- |");
    for (i, (name, per_commit, strict)) in runs.into_iter().enumerate() {
        let (rate, size) = run(&i.to_string(), per_commit, strict)?;
        println!("| {name} | {rate:.0} | {size:.0} |");
    }
    Ok(())
}
