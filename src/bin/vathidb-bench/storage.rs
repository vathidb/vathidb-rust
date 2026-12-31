//! Storage costs: put (with fsync), get, document insert, key scan, a query with and without
//! a field index, and open with a checkpoint and with full verification.

use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Duration;

use vathidb::query::{Filter, Query};
use vathidb::{KdfParams, Store};

use crate::stats::{Row, XorShift, measure};

const PASSWORD: &[u8] = b"Tq8-vexed-Lunar-orbit-51";

/// Results plus `#` notes (file size per record).
pub fn run(records: usize, size: usize, batch: usize) -> (Vec<Row>, Vec<String>) {
    let path = std::env::temp_dir().join(format!("vathidb-bench-{}-{size}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let rows = workload(&path, records, size, batch);
    let bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
    let note = format!(
        "# file: {records} records of {size} bytes + {} documents = {bytes} bytes, {} per entry",
        2 * records,
        bytes / (3 * records.max(1)) as u64
    );
    cleanup(&path);
    (rows, vec![note])
}

fn workload(path: &Path, records: usize, size: usize, batch: usize) -> Vec<Row> {
    let mut store = open(path);
    let pooja = store.owner_identity();
    let data = vec![b'x'; size];
    let mut rng = XorShift(0x5eed_1234_abcd_ef01);
    let label = |what: &str| match batch {
        1 => format!("{what} (fsync)"),
        n => format!("{what} (batches of {n})"),
    };
    // A batch of one is a plain write, as in earlier baselines.
    let put = per_record(records, batch, |n| match n {
        1 => drop(store.put(&pooja, &data).expect("put")),
        _ => store
            .batch(|b| (0..n).try_for_each(|_| b.put(&pooja, &data).map(drop)))
            .expect("put"),
    });
    let mut rows = vec![row(&label("put"), size, put)];
    rows.push(row(
        "get",
        size,
        measure(records, |_| {
            store.get(rng.next() % records as u64).expect("get");
        }),
    ));
    let insert = per_record(records, batch, |n| {
        let keys: Vec<_> = (0..n)
            .map(|_| format!("user-{:016x}", rng.next()))
            .collect();
        match n {
            1 => drop(
                store
                    .insert(&pooja, "users", &keys[0], &data)
                    .expect("insert"),
            ),
            _ => store
                .batch(|b| {
                    keys.iter()
                        .try_for_each(|k| b.insert(&pooja, "users", k, &data).map(drop))
                })
                .expect("insert"),
        }
    });
    rows.push(row(&label("document insert"), size, insert));
    rows.push(row(
        "key scan (all)",
        records,
        measure(10, |_| {
            black_box(store.keys("users"));
        }),
    ));
    rows.extend(queries(&mut store, records));
    drop(store);
    rows.push(row(
        "open (checkpoint)",
        3 * records,
        measure(3, |_| drop(open_with(path, false))),
    ));
    rows.push(row(
        "open (full verify)",
        3 * records,
        measure(3, |_| drop(open_with(path, true))),
    ));
    rows
}

/// One equality query over `records` JSON documents, with a full scan and with a field index.
fn queries(store: &mut Store, records: usize) -> Vec<Row> {
    let pooja = store.owner_identity();
    store
        .batch(|b| {
            (0..records).try_for_each(|i| {
                let doc = format!(r#"{{"name":"Pooja {i}","age":{}}}"#, i % 100);
                b.insert(&pooja, "people", &format!("p{i:08}"), doc.as_bytes())
                    .map(drop)
            })
        })
        .expect("batch");
    let q = Query::new("people").filter(Filter::Eq("age".into(), 42.into()));
    let scan = measure(10, |_| drop(black_box(store.find(&q).expect("find"))));
    store.create_index("people", "age").expect("index");
    let indexed = measure(10, |_| drop(black_box(store.find(&q).expect("find"))));
    vec![
        row("find age=42 (scan)", records, scan),
        row("find age=42 (index)", records, indexed),
    ]
}

/// Write `records` in commits of `batch`, timing each commit and reporting it per record.
fn per_record(records: usize, batch: usize, mut write: impl FnMut(usize)) -> Vec<Duration> {
    let commits = records.div_ceil(batch);
    measure(commits, |i| write(batch.min(records - i * batch)))
        .into_iter()
        .map(|d| d / batch as u32)
        .collect()
}

fn open(path: &Path) -> Store {
    open_with(path, false)
}

/// Open the store; `full` re-verifies every record even when a checkpoint covers them.
fn open_with(path: &Path, full: bool) -> Store {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .full_verify(full)
        .open(path, PASSWORD)
        .expect("open")
}

fn row(name: &str, bytes: usize, samples: Vec<std::time::Duration>) -> Row {
    Row {
        group: "storage",
        name: name.into(),
        bytes,
        samples,
    }
}

/// Remove the database and the lock and checkpoint files beside it.
fn cleanup(path: &Path) {
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    let side = [PathBuf::from(lock), vathidb::store::checkpoint_path(path)];
    for p in std::iter::once(path.to_path_buf()).chain(side) {
        let _ = std::fs::remove_file(p);
    }
}
