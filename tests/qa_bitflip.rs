//! QA: a single flipped bit anywhere in the file must make open fail or change nothing.

mod common;

use common::qa::{Outcome, State, audit, frame_starts, open_bytes, record_then_slh, sweep};
use common::{PASSWORD, two_records};

/// One flip per byte (bit `i % 8`), plus all eight bits of the magic and every frame header.
fn flips(bytes: &[u8]) -> Vec<usize> {
    let mut out: Vec<usize> = (0..bytes.len()).map(|i| i * 8 + i % 8).collect();
    let starts = frame_starts(bytes);
    let header = common::log::header_len(bytes);
    let headers = starts[..starts.len() - 1]
        .iter()
        .flat_map(|&s| s..s + header);
    for i in (0..8).chain(headers) {
        out.extend((0..8).map(|b| i * 8 + b));
    }
    out.sort_unstable();
    out.dedup();
    out
}

struct Sweep {
    tried: usize,
    panics: Vec<String>,
    loaded: Vec<(usize, State)>,
    audits: Vec<(usize, Vec<[u8; 32]>)>,
}

/// Open and audit the file once per flipped bit.
fn flip_all(name: &str, bytes: &[u8]) -> Sweep {
    let bits = flips(bytes);
    let results = sweep(name, &bits, |path, bit| {
        let mut b = bytes.to_vec();
        b[bit / 8] ^= 1 << (bit % 8);
        (open_bytes(path, &b), audit(&b))
    });
    let mut out = Sweep {
        tried: bits.len(),
        panics: vec![],
        loaded: vec![],
        audits: vec![],
    };
    for (bit, (opened, audited)) in results {
        match opened {
            Outcome::Panic => out.panics.push(format!("open at bit {bit}")),
            Outcome::Loaded(s) => out.loaded.push((bit, s)),
            Outcome::Error(_) => {}
        }
        match audited {
            None => out.panics.push(format!("audit at bit {bit}")),
            Some(Ok(hashes)) => out.audits.push((bit, hashes)),
            Some(Err(_)) => {}
        }
    }
    out
}

/// The byte a `(bit, _)` result is about.
fn byte<T>(result: &(usize, T)) -> usize {
    result.0 / 8
}

fn committed_hashes(bytes: &[u8]) -> Vec<[u8; 32]> {
    vathidb::store::audit_bytes(bytes).unwrap().hashes
}

#[test]
fn no_flip_panics_or_loads_a_state_that_was_never_committed() {
    let (path, states, _) = record_then_slh("qa-flip");
    let bytes = std::fs::read(&path).unwrap();
    let hashes = committed_hashes(&bytes);
    let s = flip_all("qa-flip-run", &bytes);
    assert!(s.tried > bytes.len(), "{} flips tried", s.tried);
    assert!(s.panics.is_empty(), "{:?}", s.panics);
    let mixed: Vec<_> = s
        .loaded
        .iter()
        .filter(|(_, l)| !states.contains(l))
        .collect();
    assert!(mixed.is_empty(), "{mixed:?}");
    // The audit never reports records that were not in the file.
    let forged: Vec<_> = s
        .audits
        .iter()
        .filter(|(_, h)| !hashes.starts_with(h))
        .collect();
    assert!(forged.is_empty(), "{forged:?}");
}

#[test]
fn every_flip_fails_or_loads_exactly_the_original() {
    let (path, [_, original], _) = record_then_slh("qa-flip-strict");
    let bytes = std::fs::read(&path).unwrap();
    let s = flip_all("qa-flip-strict-run", &bytes);
    let hashes = committed_hashes(&bytes);
    let old: Vec<_> = s
        .loaded
        .iter()
        .filter(|(_, l)| *l != original)
        .map(byte)
        .collect();
    let short: Vec<_> = s
        .audits
        .iter()
        .filter(|(_, h)| *h != hashes)
        .map(byte)
        .collect();
    assert!(
        old.is_empty(),
        "{} of {} flips opened old data: {old:?}",
        old.len(),
        s.tried
    );
    assert!(
        short.is_empty(),
        "{} flips audited short: {short:?}",
        short.len()
    );
}

#[test]
fn flips_inside_an_already_torn_tail_are_harmless() {
    let (path, [_, original], _) = record_then_slh("qa-flip-torn");
    let mut bytes = std::fs::read(&path).unwrap();
    let clean = bytes.len();
    bytes.extend([200, 0, 0, 0, 1, 2, 3, 4, b'{', b'"']);
    let bits: Vec<usize> = (clean * 8..bytes.len() * 8).collect();
    let results = sweep("qa-flip-torn-run", &bits, |p, bit| {
        let mut b = bytes.clone();
        b[bit / 8] ^= 1 << (bit % 8);
        open_bytes(p, &b)
    });
    for (bit, outcome) in results {
        match outcome {
            Outcome::Loaded(s) => assert_eq!(s, original, "bit {bit}"),
            Outcome::Error(_) => {}
            Outcome::Panic => panic!("open panicked at bit {bit}"),
        }
    }
}

#[test]
fn a_flip_in_a_middle_frame_length_is_not_mistaken_for_a_torn_write() {
    let path = two_records("qa-flip-len");
    let mut bytes = std::fs::read(&path).unwrap();
    // Flip the top length byte of the second record (frame 6), so it runs past the file's end.
    let len_top = frame_starts(&bytes)[6] + 3;
    bytes[len_top] ^= 0x80;
    std::fs::write(&path, &bytes).unwrap();
    let s = common::open(&path, PASSWORD);
    assert!(
        s.is_err(),
        "loaded {} of 2 committed records",
        s.unwrap().len()
    );
}

#[test]
fn a_flip_in_the_final_commit_is_not_mistaken_for_a_torn_write() {
    let path = two_records("qa-flip-last");
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 5;
    bytes[last] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    let s = common::open(&path, PASSWORD);
    assert!(
        s.is_err(),
        "loaded {} of 2 committed records",
        s.unwrap().len()
    );
}

#[test]
fn the_audit_rejects_a_file_whose_commits_were_all_cut_off() {
    let path = two_records("qa-flip-audit");
    let mut bytes = std::fs::read(&path).unwrap();
    // The key slot frame's length now runs past the end, so every later frame is dropped.
    let len_top = frame_starts(&bytes)[1] + 3;
    bytes[len_top] ^= 0x80;
    std::fs::write(&path, &bytes).unwrap();
    assert!(common::open(&path, PASSWORD).is_err());
    let audit = vathidb::store::audit_bytes(&bytes);
    assert!(
        audit.is_err(),
        "audit passed with {} records",
        audit.unwrap().hashes.len()
    );
}
