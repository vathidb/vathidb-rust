//! A failing checkpoint is tried less often as the store grows, at 1/100 of the default gap.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::storage::{RealDisk, Storage};
use super::{CHECKPOINT_EXT, Store};
use crate::KdfParams;

/// The real disk, except that checkpoint files can't be saved; counts the tries.
#[derive(Clone, Default)]
struct NoCheckpoints(Arc<AtomicUsize>);

impl Storage for NoCheckpoints {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(p)
    }
    fn read_at(&self, p: &Path, o: u64, l: usize) -> io::Result<Vec<u8>> {
        RealDisk.read_at(p, o, l)
    }
    fn size(&self, p: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(p)
    }
    fn write_at(&self, p: &Path, o: u64, b: &[u8]) -> io::Result<()> {
        RealDisk.write_at(p, o, b)
    }
    fn set_len(&self, p: &Path, l: u64) -> io::Result<()> {
        RealDisk.set_len(p, l)
    }
    fn sync_data(&self, p: &Path) -> io::Result<()> {
        RealDisk.sync_data(p)
    }
    fn create(&self, p: &Path, b: &[u8]) -> io::Result<()> {
        if p.to_string_lossy().ends_with(CHECKPOINT_EXT) {
            self.0.fetch_add(1, Ordering::SeqCst);
            return Err(io::Error::other("no room for Pooja's checkpoint"));
        }
        RealDisk.create(p, b)
    }
    fn sync_parent(&self, p: &Path) -> io::Result<()> {
        RealDisk.sync_parent(p)
    }
}

#[test]
fn a_failing_checkpoint_is_tried_less_often_as_the_store_grows() {
    let path = std::env::temp_dir().join(format!("vathidb-ckpt-growth-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let disk = NoCheckpoints::default();
    // A fresh password each run; the test never opens the file again.
    let password = hex::encode(crate::crypto::random_bytes::<24>());
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(&path, password.as_bytes())
        .unwrap();
    s.checkpoint_every = 10;
    let pooja = s.owner_identity();
    let ten = |s: &mut Store| {
        s.batch(|b| (0..10).try_for_each(|_| b.put(&pooja, b"Pooja").map(drop)))
            .unwrap()
    };
    for _ in 0..32 {
        ten(&mut s);
    }
    let before = disk.0.load(Ordering::SeqCst);
    for _ in 0..16 {
        ten(&mut s);
    }
    let tries = disk.0.load(Ordering::SeqCst) - before;
    // From 320 records the gap is at least 20, so 160 more cost at most 8 tries.
    assert!(
        tries <= 8,
        "{tries} checkpoint tries for 160 records at 320+"
    );
    let _ = std::fs::remove_file(&path);
}
