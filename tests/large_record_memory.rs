//! A large record is not copied many times over: peak memory stays a small multiple of it.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use common::{PASSWORD, open, tmp};

/// Bytes allocated now, and the most since the last `reset`.
static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, counting bytes so the test sees the peak.
struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        PEAK.fetch_max(NOW.fetch_add(l.size(), SeqCst) + l.size(), SeqCst);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), SeqCst);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let now = NOW.fetch_add(n, SeqCst) + n;
        PEAK.fetch_max(now, SeqCst);
        NOW.fetch_sub(l.size(), SeqCst);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Size of the record written; large enough that it dominates every other allocation.
const RECORD: usize = 16 << 20;
/// Most memory one step may take beyond its start, in record sizes; it was about 10 before.
const MOST_COPIES: usize = 7;

/// Peak memory of `step` beyond what was allocated when it started, in bytes.
fn peak_of<T>(step: impl FnOnce() -> T) -> (T, usize) {
    let start = NOW.load(SeqCst);
    PEAK.store(start, SeqCst);
    let out = step();
    (out, PEAK.load(SeqCst) - start)
}

#[test]
fn a_large_record_is_written_and_read_without_many_copies() {
    let db = tmp("large-record-memory");
    let data = vec![b'P'; RECORD];
    let mut s = open(&db, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.put(&me, b"first, so the large record is appended")
        .unwrap();
    let (id, write) = peak_of(|| s.put(&me, &data).unwrap());
    drop(s);
    let (s, opened) = peak_of(|| open(&db, PASSWORD).unwrap());
    let (back, read) = peak_of(|| s.get(id).unwrap());
    assert!(*back == data);
    eprintln!("write {write}, open {opened}, read {read} bytes for {RECORD}");
    for (what, peak) in [("write", write), ("open", opened), ("read", read)] {
        assert!(
            peak <= MOST_COPIES * RECORD,
            "{what} took {} record sizes",
            peak / RECORD
        );
    }
}
