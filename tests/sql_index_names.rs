//! A SQL query that gives its table a short name still uses the table's field index.

mod common;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{PASSWORD, tmp};
use vathidb::store::{RealDisk, Storage};
use vathidb::{KdfParams, Store};

/// The real disk, counting reads of parts of a file.
#[derive(Clone, Default)]
struct Counting(Arc<AtomicUsize>);

impl Storage for Counting {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(path)
    }
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.0.fetch_add(1, Ordering::SeqCst);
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
fn a_short_table_name_keeps_the_field_index() {
    let disk = Counting::default();
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(tmp("pooja-sql-alias"), PASSWORD)
        .unwrap();
    let pooja = s.owner_identity();
    s.batch(|b| {
        for n in 0..400 {
            let doc = format!(r#"{{"name":"Pooja {n}","n":{n}}}"#);
            b.insert(&pooja, "people", &format!("p{n}"), doc.as_bytes())?;
        }
        Ok(())
    })
    .unwrap();
    s.create_index("people", "n").unwrap();
    let reads = |s: &Store, sql: &str| {
        let before = disk.0.load(Ordering::SeqCst);
        let rows = s.sql(sql).unwrap();
        (rows.len(), disk.0.load(Ordering::SeqCst) - before)
    };
    let (plain_rows, plain_reads) = reads(&s, "SELECT n FROM people WHERE n = 7");
    let (named_rows, named_reads) = reads(&s, "SELECT p.n FROM people p WHERE p.n = 7");
    assert_eq!((plain_rows, named_rows), (1, 1));
    assert!(
        named_reads <= plain_reads + 2,
        "{named_reads} reads, {plain_reads} without a name"
    );
}
