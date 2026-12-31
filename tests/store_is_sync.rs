//! A Store can sit behind an RwLock shared by reader threads.
mod common;
use std::sync::{Arc, RwLock};

#[test]
fn a_store_can_be_read_from_several_threads_behind_a_rwlock() {
    let p = common::two_records("sync-rwlock");
    let db = Arc::new(RwLock::new(common::open(&p, common::PASSWORD).unwrap()));
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let db = db.clone();
            std::thread::spawn(move || db.read().unwrap().get(0).unwrap().len())
        })
        .collect();
    for r in readers {
        assert_eq!(r.join().unwrap(), 5);
    }
}
