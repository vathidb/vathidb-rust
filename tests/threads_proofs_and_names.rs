//! A store moves between threads, a file with its post-quantum signers taken out is refused,
//! an old file can't claim a new format name, and record ids out of range are not found.

mod common;

use std::sync::{Arc, Mutex};

use common::log::{edit_entries, edit_json_entries};
use common::{PASSWORD, open, tmp};
use vathidb::{Store, VathiDbError};

#[test]
fn a_store_can_move_to_another_thread_behind_a_mutex() {
    fn sendable<T: Send>() {}
    sendable::<Store>();
    let s = Arc::new(Mutex::new(open(tmp("pooja-thread"), PASSWORD).unwrap()));
    let worker = Arc::clone(&s);
    std::thread::spawn(move || {
        let mut s = worker.lock().unwrap();
        let pooja = s.owner_identity();
        s.put(&pooja, b"Pooja Gosika").unwrap();
    })
    .join()
    .unwrap();
    assert_eq!(s.lock().unwrap().len(), 1);
}

#[test]
fn a_batch_with_its_post_quantum_signer_and_seal_taken_out_is_refused() {
    let path = tmp("pooja-no-pq");
    {
        let mut s = open(&path, PASSWORD).unwrap();
        let pooja = s.owner_identity();
        s.batch(|b| (0..3).try_for_each(|_| b.put(&pooja, b"Pooja").map(drop)))
            .unwrap();
    }
    edit_entries(&path, |entries| {
        entries.retain(|e| e["type"] != "pq_signer" && e["type"] != "seal")
    });
    assert!(vathidb::store::audit_file(&path).is_err());
    assert!(open(&path, PASSWORD).is_err());
    let py = std::process::Command::new("python3")
        .args(["tools/verify/vathidb_verify.py".as_ref(), path.as_os_str()])
        .output();
    if let Ok(out) = py {
        assert_eq!(
            out.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn an_old_file_that_names_the_new_format_is_refused() {
    let path = tmp("pooja-v4-name");
    std::fs::copy("tests/fixtures/v4.log", &path).unwrap();
    edit_json_entries(&path, |entries| entries[0]["labels"] = "vathidb".into());
    let opened = vathidb::Store::open(&path, b"fixture-pw");
    assert!(
        matches!(opened, Err(VathiDbError::Corrupt(0))),
        "{:?}",
        opened.err()
    );
}

#[test]
fn record_ids_past_the_end_are_not_found() {
    let mut s = open(tmp("pooja-big-id"), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    let far = u64::from(u32::MAX) + 1;
    assert!(matches!(s.get(far), Err(VathiDbError::NotFound(_))));
    assert!(matches!(
        s.prove_record(far),
        Err(VathiDbError::NotFound(_))
    ));
    assert!(matches!(s.record_hash(far), Err(VathiDbError::NotFound(_))));
    assert_eq!(s.time_of(far), None);
}
