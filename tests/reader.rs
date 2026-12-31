//! Readers on other threads keep a frozen view while the store goes on writing.

mod common;

use std::thread;

use common::{PASSWORD, open, tmp};
use vathidb::store::Reader;

fn assert_send<T: Send + Sync>() {}

#[test]
fn a_reader_can_move_to_another_thread() {
    assert_send::<Reader>();
}

#[test]
fn a_reader_on_another_thread_keeps_its_view_while_the_store_writes() {
    let path = tmp("reader-thread");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", b"Pooja").unwrap();
    s.put(&pooja, b"first").unwrap();
    let reader = s.reader();

    let seen = thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..50 {
            let view = reader.snapshot();
            seen.push((
                view.len(),
                view.get_doc("people", "pooja").unwrap().to_vec(),
                view.get(1).unwrap().to_vec(),
            ));
        }
        seen
    });
    for i in 0..20 {
        s.update(
            &pooja,
            "people",
            "pooja",
            format!("Pooja Gosika {i}").as_bytes(),
        )
        .unwrap();
    }
    for (len, doc, record) in seen.join().unwrap() {
        assert_eq!(len, 2);
        assert_eq!(doc, b"Pooja");
        assert_eq!(record, b"first");
    }
    assert_eq!(*s.get_doc("people", "pooja").unwrap(), b"Pooja Gosika 19");
}

#[test]
fn a_reader_runs_queries_over_its_view() {
    let path = tmp("reader-sql");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "people", "pooja", br#"{"name":"Pooja","age":30}"#)
        .unwrap();
    let reader = s.reader();
    s.insert(&pooja, "people", "gosika", br#"{"name":"Gosika","age":40}"#)
        .unwrap();
    let rows = thread::spawn(move || reader.snapshot().sql("SELECT name FROM people").unwrap())
        .join()
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].key, "pooja");
    assert_eq!(s.sql("SELECT name FROM people").unwrap().len(), 2);
}

#[test]
fn a_reader_still_reads_records_from_before_a_key_rotation() {
    let path = tmp("reader-rotate");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja before").unwrap();
    let reader = s.reader();
    s.rotate_keys(PASSWORD).unwrap();
    drop(s);
    assert_eq!(*reader.snapshot().get(0).unwrap(), b"Pooja before");
}
