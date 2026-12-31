//! `open_with_anchor` refuses a deleted database instead of starting an empty one.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::Store;
use vathidb::store::FileAnchor;

#[test]
fn a_deleted_database_is_not_recreated_empty() {
    let path = tmp("anchor-deleted");
    let dir = tmp("anchor-deleted-dir");
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja").unwrap();
    drop(s);
    assert!(Store::open_with_anchor(&path, PASSWORD, FileAnchor::new(&dir)).is_ok());
    std::fs::remove_file(&path).unwrap();
    assert!(Store::open_with_anchor(&path, PASSWORD, FileAnchor::new(&dir)).is_err());
    assert!(!path.exists());
}
