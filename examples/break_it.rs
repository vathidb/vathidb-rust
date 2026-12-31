//! Try to break it: change, cut, swap or roll back a vathidb file, and watch each attack get
//! caught. Run with `cargo run --release --example break_it`; it exits non-zero if any attack
//! goes unnoticed.

use std::fs;
use std::path::Path;

use vathidb::encoding::crc32;
use vathidb::{FileAnchor, Store, VathiDbError};

const PASSWORD: &[u8] = b"Tq8-vexed-Lunar-orbit-51";

/// One database, its anchor folder, and a copy of the file from when it held one record.
struct Base {
    db: Vec<u8>,
    anchor: (String, Vec<u8>),
    older: Vec<u8>,
    stranger: Vec<u8>,
}

fn open(path: &Path, anchors: &Path, password: &[u8]) -> Result<Store, VathiDbError> {
    Store::options()
        .anchor(FileAnchor::new(anchors))
        .open(path, password)
}

fn setup(dir: &Path) -> Base {
    let (db, anchors) = (dir.join("pooja.vathidb"), dir.join("anchors"));
    fs::create_dir_all(&anchors).expect("anchor folder");
    let mut store = open(&db, &anchors, PASSWORD).expect("create");
    let pooja = store.owner_identity();
    store.put(&pooja, b"Pooja Gosika: salary 100").expect("put");
    let older = fs::read(&db).expect("read");
    store.put(&pooja, b"Pooja Gosika: salary 120").expect("put");
    store.put(&pooja, b"Pooja Gosika: promoted").expect("put");
    drop(store);
    let entry = fs::read_dir(&anchors)
        .expect("anchors")
        .next()
        .expect("anchor")
        .expect("entry");
    let anchor = (
        entry.file_name().to_string_lossy().into_owned(),
        fs::read(entry.path()).expect("anchor"),
    );
    let stranger_path = dir.join("stranger.vathidb");
    let mut stranger = Store::open(&stranger_path, b"Another-strong-pass-88").expect("stranger");
    let them = stranger.owner_identity();
    stranger.put(&them, b"someone else's data").expect("put");
    drop(stranger);
    let stranger = fs::read(&stranger_path).expect("read");
    Base {
        db: fs::read(&db).expect("read"),
        anchor,
        older,
        stranger,
    }
}

/// Run one attack on a fresh copy of `base`; true if opening the attacked file failed.
fn attack(name: &str, dir: &Path, base: &Base, change: impl Fn(&mut Vec<u8>, &Base)) -> bool {
    let dir = dir.join(name.replace(' ', "-"));
    let (db, anchors) = (dir.join("pooja.vathidb"), dir.join("anchors"));
    fs::create_dir_all(&anchors).expect("folder");
    fs::write(anchors.join(&base.anchor.0), &base.anchor.1).expect("anchor");
    let mut bytes = base.db.clone();
    change(&mut bytes, base);
    fs::write(&db, bytes).expect("write");
    let caught = match open(&db, &anchors, PASSWORD) {
        Err(e) => {
            println!("caught   {name}: {e}");
            true
        }
        Ok(s) => {
            println!("MISSED   {name}: opened with {} records", s.len());
            false
        }
    };
    let _ = fs::remove_dir_all(&dir);
    caught
}

fn flip(bytes: &mut [u8], fraction: f64) {
    let i = (bytes.len() as f64 * fraction) as usize;
    bytes[i] ^= 0x01;
}

/// Flip one byte in the middle of the largest entry and recompute its checksums, as an attacker
/// who knows the file format would, so only the cryptography can notice.
fn edit_entry(bytes: &mut [u8]) {
    let u32_at = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"));
    let (mut pos, mut largest) = (8, (0, 0));
    while pos + 12 <= bytes.len() {
        let len = u32_at(bytes, pos) as usize;
        largest = largest.max((len, pos));
        pos += 12 + len;
    }
    let (len, at) = largest;
    bytes[at + 12 + len / 2] ^= 0x01;
    let crc = crc32::hash(&bytes[at + 12..at + 12 + len]).to_le_bytes();
    bytes[at + 4..at + 8].copy_from_slice(&crc);
    let header = crc32::hash(&bytes[at..at + 8]).to_le_bytes();
    bytes[at + 8..at + 12].copy_from_slice(&header);
}

fn main() {
    let dir = std::env::temp_dir().join(format!("vathidb-break-it-{}", std::process::id()));
    let base = setup(&dir.join("base"));
    let results = [
        attack("flip one bit near the start", &dir, &base, |b, _| {
            flip(b, 0.1)
        }),
        attack("flip one bit in the middle", &dir, &base, |b, _| {
            flip(b, 0.5)
        }),
        attack("flip one bit near the end", &dir, &base, |b, _| {
            flip(b, 0.95)
        }),
        attack(
            "change a record and fix its checksums",
            &dir,
            &base,
            |b, _| edit_entry(b),
        ),
        attack("restore an older copy", &dir, &base, |b, base| {
            *b = base.older.clone()
        }),
        attack("delete the end of the file", &dir, &base, |b, _| {
            b.truncate(b.len() * 2 / 3)
        }),
        attack("swap in a stranger's database", &dir, &base, |b, base| {
            *b = base.stranger.clone()
        }),
    ];
    let _ = fs::remove_dir_all(&dir);
    let missed = results.iter().filter(|caught| !**caught).count();
    println!(
        "\n{} of {} attacks caught",
        results.len() - missed,
        results.len()
    );
    if missed > 0 {
        std::process::exit(1);
    }
}
