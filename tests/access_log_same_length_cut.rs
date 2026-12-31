//! A same-length edit of the access log's newest lines is refused while the `.checked` mark is there.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{PASSWORD, two_records};

fn side(log: &Path, ext: &str) -> PathBuf {
    PathBuf::from(format!("{}.{ext}", log.display()))
}

/// Replace the last `k` lines with one line of the same length that starts with a zero byte.
fn zero_last_lines(log: &Path, k: usize) {
    let bytes = fs::read(log).unwrap();
    let body = &bytes[..bytes.len() - 1];
    let mut starts: Vec<usize> = body
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .map(|(i, _)| i + 1)
        .collect();
    starts.insert(0, 0);
    let cut = starts[starts.len() - k];
    let mut out = bytes[..cut].to_vec();
    let mut tail: Vec<u8> = bytes[cut..bytes.len() - 1]
        .iter()
        .map(|&b| if b == b'\n' { b' ' } else { b })
        .collect();
    tail[0] = 0;
    out.extend(tail);
    out.push(b'\n');
    assert_eq!(out.len(), bytes.len());
    fs::write(log, out).unwrap();
}

#[test]
fn zeroed_trailing_lines_are_refused_while_the_mark_is_in_place() {
    let mut s = common::open(two_records("access-same-length-cut"), PASSWORD).unwrap();
    let log = std::env::temp_dir().join(format!("vathidb-cut-{}.access", std::process::id()));
    let _ = (
        fs::remove_file(&log),
        fs::remove_file(side(&log, "checked")),
    );
    {
        let mut a = s.audited(&log).unwrap();
        a.get(0).unwrap();
        a.get(1).unwrap();
        a.sql("SELECT * FROM salaries").err();
    }
    assert!(side(&log, "checked").exists());
    zero_last_lines(&log, 3);
    assert!(s.audited(&log).is_err(), "the edited log must be refused");
    let _ = (
        fs::remove_file(&log),
        fs::remove_file(side(&log, "checked")),
    );
}
