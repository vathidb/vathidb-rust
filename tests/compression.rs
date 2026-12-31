//! Optional compression: records are compressed before padding and encryption, and the
//! signed cipher label says so.

mod common;

use common::log::{edit_entries, read_entries};
use common::{PASSWORD, tmp};
use vathidb::{KdfParams, Store};

fn open(path: &std::path::Path, compress: bool) -> Store {
    Store::options()
        .kdf(KdfParams::MINIMUM)
        .compress(compress)
        .open(path, PASSWORD)
        .unwrap()
}

fn write(name: &str, compress: bool) -> (std::path::PathBuf, Vec<u8>) {
    let path = tmp(name);
    let mut s = open(&path, compress);
    let pooja = s.owner_identity();
    let text = b"Pooja Gosika wrote this line. ".repeat(400);
    s.put(&pooja, &text).unwrap();
    s.insert(&pooja, "notes", "pooja", br#"{"name":"Pooja"}"#)
        .unwrap();
    (path, text)
}

#[test]
fn compressed_records_read_back_and_take_less_space() {
    let (plain, text) = write("compress-off", false);
    let (packed, _) = write("compress-on", true);
    let size = |p: &std::path::Path| std::fs::metadata(p).unwrap().len();
    assert!(
        size(&packed) * 2 < size(&plain),
        "{} vs {}",
        size(&packed),
        size(&plain)
    );
    let s = common::open(&packed, PASSWORD).unwrap();
    assert_eq!(*s.get(0).unwrap(), text);
    assert_eq!(
        &*s.get_doc("notes", "pooja").unwrap(),
        br#"{"name":"Pooja"}"#
    );
    s.verify().unwrap();
    let records: Vec<_> = read_entries(&packed)
        .into_iter()
        .filter(|e| e["type"] == "record")
        .collect();
    assert!(
        records
            .iter()
            .all(|r| r["cipher"].as_str().unwrap().starts_with("lz4+"))
    );
}

#[test]
fn a_store_can_switch_compression_on_later() {
    let (path, text) = write("compress-later", false);
    let mut s = open(&path, true);
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja, compressed").unwrap();
    let s = open(&path, false);
    assert_eq!(*s.get(0).unwrap(), text);
    assert_eq!(&*s.get(2).unwrap(), b"Pooja, compressed");
}

#[test]
fn removing_the_compression_label_is_refused() {
    let (path, _) = write("compress-label", true);
    edit_entries(&path, |entries| {
        let r = entries.iter_mut().find(|e| e["type"] == "record").unwrap();
        let label = r["cipher"]
            .as_str()
            .unwrap()
            .trim_start_matches("lz4+")
            .to_owned();
        r["cipher"] = label.into();
    });
    assert!(common::open(&path, PASSWORD).is_err());
    assert!(vathidb::store::audit_file(&path).is_err());
}
