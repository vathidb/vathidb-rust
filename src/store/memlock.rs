//! Keeps key memory out of swap when several stores' keys share a page.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::Mutex;

/// Pages locked by open stores: page address to (users, lock).
static PAGES: Mutex<BTreeMap<usize, (usize, region::LockGuard)>> = Mutex::new(BTreeMap::new());

/// The pages one store locked; each is unlocked only when its last user drops.
pub(crate) struct PageLock(Vec<usize>);

/// Lock the pages holding `value`, counting stores that share a page. Best effort: the OS may
/// refuse (for example, a low locked-memory limit), and such a page is left unlocked.
pub(crate) fn lock<T>(value: &T) -> PageLock {
    let page = region::page::size();
    let addr = value as *const T as usize;
    let (start, end) = (
        addr / page * page,
        (addr + size_of::<T>().max(1)).div_ceil(page) * page,
    );
    let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
    let mut held = Vec::new();
    for p in (start..end).step_by(page) {
        match pages.entry(p) {
            Entry::Occupied(mut e) => e.get_mut().0 += 1,
            Entry::Vacant(e) => match region::lock(p as *const u8, page) {
                Ok(guard) => _ = e.insert((1, guard)),
                Err(_) => continue,
            },
        }
        held.push(p);
    }
    PageLock(held)
}

impl Drop for PageLock {
    fn drop(&mut self) {
        let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
        for p in &self.0 {
            if let Entry::Occupied(mut e) = pages.entry(*p) {
                e.get_mut().0 -= 1;
                if e.get().0 == 0 {
                    drop(e.remove());
                }
            }
        }
    }
}

/// Keys held in locked memory, shared with readers; wiped before their page is unlocked.
pub(crate) struct Held {
    // Fields drop in order: the page is unlocked before the keys' memory is freed.
    _locked: PageLock,
    keys: Box<crate::crypto::Keys>,
}

impl Drop for Held {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut *self.keys);
    }
}

impl Held {
    pub(crate) fn new(keys: crate::crypto::Keys) -> std::sync::Arc<Self> {
        let keys = Box::new(keys);
        let locked = lock(&*keys);
        std::sync::Arc::new(Held {
            _locked: locked,
            keys,
        })
    }
}

impl std::ops::Deref for Held {
    type Target = crate::crypto::Keys;
    fn deref(&self) -> &Self::Target {
        &self.keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users(addr: usize) -> usize {
        let page = addr / region::page::size() * region::page::size();
        PAGES.lock().unwrap().get(&page).map_or(0, |(n, _)| *n)
    }

    #[test]
    fn a_shared_page_stays_locked_until_its_last_user_drops() {
        let keys = [[7u8; 32], [9u8; 32]];
        let (a, b) = (lock(&keys[0]), lock(&keys[1]));
        let addr = &keys[0] as *const _ as usize;
        if a.0.is_empty() {
            return; // The OS refused to lock memory here; nothing to count.
        }
        assert!(users(addr) >= 2);
        drop(a);
        assert!(users(addr) >= 1, "Pooja's other keys lost their lock");
        drop(b);
    }
}
