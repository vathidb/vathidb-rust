//! Page files that are cut short or fail to write, a public log with a gap, and a damaged last
//! frame that ends in a zero byte.

mod common;

use std::fs;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;
use vathidb::btree::{BTree, DiskTree};
use vathidb::witness::public_log::{self, check, entry};

fn tree(entries: u64, key_len: usize) -> BTree {
    let mut t = BTree::new(8);
    for i in 0..entries {
        let mut key = format!("pooja-{i:05}").into_bytes();
        key.resize(key_len.max(key.len()), b'g');
        t.insert(&key, i);
    }
    t
}

#[test]
fn a_page_file_cut_short_never_opens() {
    let file = tmp("pages-cut");
    tree(300, 0).write_pages(&file).unwrap();
    let whole = fs::read(&file).unwrap();
    assert!(DiskTree::open(&file).is_ok());
    for cut in 1..80 {
        fs::write(&file, &whole[..whole.len() - cut]).unwrap();
        assert!(DiskTree::open(&file).is_err(), "cut by {cut}");
    }
}

#[test]
fn a_failed_write_keeps_the_old_page_file() {
    let file = tmp("pages-failed");
    let root = tree(50, 0).write_pages(&file).unwrap();
    // Three keys of 6 MiB make one node over the size a reader accepts.
    let big = tree(3, 6 << 20).write_pages(&file);
    assert!(matches!(big, Err(VathiDbError::TooLarge(_))), "{big:?}");
    assert!(DiskTree::open_expecting(&file, &root).is_ok());
}

#[test]
fn a_public_log_with_a_missing_checkpoint_is_refused() {
    let (path, dir) = (tmp("plog-gap"), tmp("plog-gap").with_extension("log"));
    let mut s = open(&path, PASSWORD).unwrap();
    let me = s.owner_identity();
    for i in 0..3 {
        s.put(&me, format!("Pooja {i}").as_bytes()).unwrap();
        s.publish(&dir).unwrap();
    }
    fs::remove_file(entry(&dir, 1, "checkpoint")).unwrap();
    let vkey = s.checkpoint_vkey();
    assert!(
        check(&dir, &[&vkey])
            .unwrap_err()
            .to_string()
            .contains("checkpoint 1 is missing")
    );
    s.put(&me, b"Pooja Gosika").unwrap();
    assert!(s.publish(&dir).is_err());
    assert!(public_log::len(&dir).is_err());
}

#[test]
fn a_last_frame_failing_its_checksum_and_ending_in_zero_bytes_was_cut_off_by_a_crash() {
    let path = common::two_records("zero-ended");
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    // The last frame now fails its checksum and ends in one zero byte.
    match bytes[last] {
        0 => bytes[last - 1] ^= 0xff,
        _ => bytes[last] = 0,
    }
    fs::write(&path, &bytes).unwrap();
    // FORMAT.md section 1: that frame and everything after it are ignored, so the last commit is gone.
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 1);
}
