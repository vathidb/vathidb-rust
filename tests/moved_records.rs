//! After another program rewrites the file, an open store finds its records with one scan.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{PASSWORD, tmp};
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store};

/// The real disk, counting whole-file reads.
#[derive(Clone, Default)]
struct Counting(Arc<AtomicUsize>);

impl Storage for Counting {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.0.fetch_add(1, Ordering::SeqCst);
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
        RealDisk.create(path, bytes)
    }
    fn sync_parent(&self, path: &Path) -> io::Result<()> {
        RealDisk.sync_parent(path)
    }
}

#[test]
fn reads_after_another_program_changes_the_password_scan_the_file_once() {
    let path = tmp("moved-records");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.batch(|b| (0..30).try_for_each(|i| b.put(&pooja, format!("Pooja {i}").as_bytes()).map(drop)))
        .unwrap();
    drop(s);
    let disk = Counting::default();
    let reader = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(&path, PASSWORD)
        .unwrap();
    let mut other = common::open(&path, PASSWORD).unwrap();
    other.change_password(b"Gosika-new-strong-pass-42").unwrap();
    drop(other);
    let before = disk.0.load(Ordering::SeqCst);
    for i in 0..30 {
        assert_eq!(*reader.get(i).unwrap(), format!("Pooja {i}").into_bytes());
    }
    assert!(disk.0.load(Ordering::SeqCst) - before <= 1);
}

#[test]
fn proofs_from_kept_subtrees_match_proofs_from_every_record() {
    use vathidb::merkle;
    let path = tmp("kept-subtrees");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for round in 0..3 {
        s.batch(|b| {
            (0..150).try_for_each(|i| b.put(&pooja, format!("{round} {i}").as_bytes()).map(drop))
        })
        .unwrap();
        let n = s.len() as u64;
        let leaves: Vec<_> = (0..n)
            .map(|i| merkle::leaf(&s.record_hash(i).unwrap()))
            .collect();
        for m in [0, 1, 63, 64, 65, 128, 149, 150, n - 1, n] {
            let m = m.min(n);
            assert_eq!(
                s.prove_append_only(m).unwrap(),
                merkle::prove_consistency(&leaves, m as usize).unwrap()
            );
        }
        for i in [0, 64, 127, n - 1] {
            assert_eq!(
                s.prove_record(i).unwrap(),
                merkle::prove_inclusion(&leaves, i as usize).unwrap()
            );
        }
        assert_eq!(merkle::root(&leaves), s.merkle_root());
    }
}
