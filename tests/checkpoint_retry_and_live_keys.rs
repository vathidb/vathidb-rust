//! A checkpoint that can't be saved is not tried again at every write, and queries of now and of
//! an earlier point see the right documents.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{PASSWORD, tmp};
use serde_json::json;
use vathidb::query::{Filter, Query};
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store};

/// The real disk, except that checkpoint files can't be saved; counts the tries.
#[derive(Clone, Default)]
struct NoCheckpoints(Arc<AtomicUsize>);

impl Storage for NoCheckpoints {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(path)
    }
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        RealDisk.read_at(path, offset, len)
    }
    fn size(&self, path: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(path)
    }
    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
        RealDisk.write_at(path, offset, bytes)
    }
    fn set_len(&self, path: &Path, len: u64) -> io::Result<()> {
        RealDisk.set_len(path, len)
    }
    fn sync_data(&self, path: &Path) -> io::Result<()> {
        RealDisk.sync_data(path)
    }
    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        if path.to_string_lossy().ends_with(".vathidb-ckpt") {
            self.0.fetch_add(1, Ordering::SeqCst);
            return Err(io::Error::other("no room for Pooja's checkpoint"));
        }
        RealDisk.create(path, bytes)
    }
    fn sync_parent(&self, path: &Path) -> io::Result<()> {
        RealDisk.sync_parent(path)
    }
}

#[test]
fn a_failed_checkpoint_waits_a_full_gap_before_the_next_try() {
    let disk = NoCheckpoints::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(tmp("pooja-ckpt-retry"), PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    s.batch(|b| (0..1000).try_for_each(|_| b.put(&pooja, b"x").map(drop)))
        .unwrap();
    let tries = disk.0.load(Ordering::SeqCst);
    assert_eq!(tries, 1);
    for _ in 0..5 {
        s.put(&pooja, b"from Pooja").unwrap();
    }
    assert_eq!(disk.0.load(Ordering::SeqCst), tries);
}

#[test]
fn queries_of_now_skip_deleted_documents_and_earlier_views_keep_them() {
    let mut s = common::open(tmp("pooja-live-keys"), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for n in 0..20 {
        let doc = json!({"name": format!("Pooja {n}"), "n": n}).to_string();
        s.insert(&pooja, "people", &format!("pooja-{n:02}"), doc.as_bytes())
            .unwrap();
    }
    let before = s.len() as u64;
    for n in 1..20 {
        s.delete(&pooja, "people", &format!("pooja-{n:02}"))
            .unwrap();
    }
    let all = Query::new("people").filter(Filter::Gt("n".into(), json!(-1)));
    assert_eq!(s.find(&all).unwrap().len(), 1);
    assert_eq!(s.keys("people"), vec!["pooja-00"]);
    let then = s.as_of(before).unwrap();
    assert_eq!(then.keys("people").len(), 20);
}
