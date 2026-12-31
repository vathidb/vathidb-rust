//! A failing checkpoint is tried less often as the store grows, and an access log cut back below its sealed mark is refused.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{PASSWORD, open, tmp};
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store, VathiDbError};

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
        if p.to_string_lossy()
            .ends_with(vathidb::store::CHECKPOINT_EXT)
        {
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
    let disk = NoCheckpoints::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(tmp("ckpt-gap-growth"), PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    let thousand = |s: &mut Store| {
        s.batch(|b| (0..1000).try_for_each(|_| b.put(&pooja, b"Pooja").map(drop)))
            .unwrap()
    };
    for _ in 0..32 {
        thousand(&mut s);
    }
    let before = disk.0.load(Ordering::SeqCst);
    for _ in 0..16 {
        thousand(&mut s);
    }
    let tries = disk.0.load(Ordering::SeqCst) - before;
    // From 32,000 records the gap is at least 2,000, so 16,000 more cost at most 8 tries.
    assert!(
        tries <= 8,
        "{tries} checkpoint tries for 16,000 records at 32,000+"
    );
}

#[test]
fn an_access_log_cut_below_its_sealed_mark_is_refused() {
    let db = tmp("access-cut-db");
    let mut s = open(&db, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja Gosika").unwrap();
    let log = tmp("access-cut.log");
    let _ = std::fs::remove_file(format!("{}.checked", log.display()));
    for _ in 0..3 {
        s.audited(&log).unwrap().get(0).unwrap();
    }
    let bytes = std::fs::read(&log).unwrap();
    let last = bytes[..bytes.len() - 1]
        .iter()
        .rposition(|&b| b == b'\n')
        .unwrap()
        + 1;
    std::fs::write(&log, &bytes[..last]).unwrap();
    assert!(matches!(
        s.audited(&log).map(drop),
        Err(VathiDbError::AccessLogTampered(_))
    ));
}
