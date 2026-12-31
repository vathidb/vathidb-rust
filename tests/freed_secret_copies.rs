//! No secret-handling path frees a heap buffer that still holds a copy of the secret: a global allocator scans every freed block.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use vathidb::{KeyFile, RecoveryKey, RecoveryShare};

struct Scan;

static ON: AtomicBool = AtomicBool::new(false);
static HIT: AtomicBool = AtomicBool::new(false);
static LEN: AtomicUsize = AtomicUsize::new(0);
static mut NEEDLE: [u8; 64] = [0; 64];

unsafe impl GlobalAlloc for Scan {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ON.load(Ordering::SeqCst) {
            let n = LEN.load(Ordering::SeqCst);
            let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
            let needle = unsafe { &(&(*std::ptr::addr_of!(NEEDLE)))[..n] };
            if n > 0 && block.windows(n).any(|w| w == needle) {
                HIT.store(true, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        // Done as alloc + copy + dealloc so the old block is scanned when freed.
        let q = unsafe { self.alloc(Layout::from_size_align_unchecked(new, l.align())) };
        if !q.is_null() {
            unsafe { std::ptr::copy_nonoverlapping(p, q, l.size().min(new)) };
            unsafe { self.dealloc(p, l) };
        }
        q
    }
}

#[global_allocator]
static A: Scan = Scan;

/// True if running `f` freed a heap block holding `needle` unwiped.
fn leaks(needle: &[u8], f: impl FnOnce()) -> bool {
    unsafe {
        (&mut (*std::ptr::addr_of_mut!(NEEDLE)))[..needle.len()].copy_from_slice(needle);
    }
    LEN.store(needle.len(), Ordering::SeqCst);
    HIT.store(false, Ordering::SeqCst);
    ON.store(true, Ordering::SeqCst);
    f();
    ON.store(false, Ordering::SeqCst);
    HIT.load(Ordering::SeqCst)
}

#[test]
fn no_freed_copies_of_secrets() {
    let k = KeyFile::generate();
    let text = k.to_text().to_string();
    let hex = text.lines().nth(1).unwrap().as_bytes()[..24].to_vec();
    let keyfile = leaks(&hex, || drop(k.to_text()));

    let r = RecoveryKey::generate();
    let rtext = r.to_text().to_string();
    let rneedle = rtext.as_bytes()[..24].to_vec();
    let recovery_to_text = leaks(&rneedle, || drop(r.to_text()));

    let spaced: String = rtext.replace('-', " ");
    let plain_hex: Vec<u8> = rtext.replace('-', "").as_bytes()[..24].to_vec();
    let recovery_parse = leaks(&plain_hex, || drop(RecoveryKey::parse(&spaced).unwrap()));

    // A share typed with spaces.
    let shares = r.split(2, 3).unwrap();
    let s0 = shares[0].to_text().to_string();
    let y = s0.rsplit('-').next().unwrap().to_string();
    let spaced_share: String = s0
        .as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    let share_needle = y.as_bytes()[..16].to_vec();
    let share_parse = leaks(&share_needle, || {
        drop(RecoveryShare::parse(&spaced_share).unwrap())
    });

    assert!(!keyfile && !share_parse && !recovery_to_text && !recovery_parse);
}
