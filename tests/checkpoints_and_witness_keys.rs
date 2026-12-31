//! A store left open while the file was put back from a backup can't write a checkpoint, and
//! witnesses started together on a new folder share one key.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;
use vathidb::witness::Book;

#[test]
fn a_checkpoint_from_a_store_whose_file_was_put_back_is_refused() {
    let path = tmp("pooja-ckpt-restore");
    let mut a = open(&path, PASSWORD).unwrap();
    let pooja = a.owner_identity();
    a.put(&pooja, b"Pooja Gosika").unwrap();
    let backup = std::fs::read(&path).unwrap();
    a.insert(&pooja, "people", "pooja", br#"{"name":"Pooja"}"#)
        .unwrap();
    std::fs::write(&path, &backup).unwrap();
    let mut b = open(&path, PASSWORD).unwrap();
    b.insert(&pooja, "people", "gosika", br#"{"name":"Gosika"}"#)
        .unwrap();
    assert!(matches!(a.checkpoint(), Err(VathiDbError::Conflict)));
    drop((a, b));
    assert_eq!(open(&path, PASSWORD).unwrap().keys("people"), ["gosika"]);
}

#[test]
fn witnesses_started_together_on_a_new_folder_keep_one_key() {
    for round in 0..10 {
        let dir = tmp(&format!("pooja-witness-race-{round}"));
        let keys: Vec<_> = (0..4)
            .map(|_| {
                let dir = dir.clone();
                std::thread::spawn(move || Book::new(&dir).unwrap().key())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        let kept = Book::new(&dir).unwrap().key();
        assert!(keys.iter().all(|k| *k == kept), "round {round}");
    }
}
