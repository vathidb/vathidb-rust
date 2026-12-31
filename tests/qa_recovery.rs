//! QA: a database cut short at any byte opens as its last complete commit or fails, never panics.

mod common;

use common::qa::{Outcome, State, audit, frame_starts, open_bytes, record_then_slh, sweep};
use common::{PASSWORD, two_records};

/// Offsets where open loaded something other than `expected(offset)` or panicked, and the
/// number of offsets where it returned an error.
fn bad_truncations(
    name: &str,
    bytes: &[u8],
    offsets: &[usize],
    expected: impl Fn(usize) -> Option<State> + Sync,
) -> (Vec<String>, usize) {
    let results = sweep(name, offsets, |path, cut| {
        // The keyless audit costs as much as an open, so it runs on every seventh offset.
        let audited = (cut % 7 == 0).then(|| audit(&bytes[..cut]));
        (open_bytes(path, &bytes[..cut]), audited)
    });
    let (mut bad, mut errors) = (vec![], 0);
    for (cut, (outcome, audited)) in results {
        if audited.is_some_and(|a| a.is_none()) {
            bad.push(format!("{cut}: audit panicked"));
        }
        match (outcome, expected(cut)) {
            (Outcome::Panic, _) => bad.push(format!("{cut}: open panicked")),
            (Outcome::Loaded(got), Some(want)) if got == want => {}
            (Outcome::Loaded(got), _) => bad.push(format!("{cut}: loaded {got:?}")),
            (Outcome::Error(_), _) => errors += 1,
        }
    }
    (bad, errors)
}

#[test]
fn every_cut_after_the_first_commit_opens_as_the_last_complete_commit() {
    let (path, [first, second], first_end) = record_then_slh("qa-cut-slh");
    let bytes = std::fs::read(&path).unwrap();
    let offsets: Vec<usize> = (first_end..=bytes.len()).collect();
    let len = bytes.len();
    let (bad, errors) = bad_truncations("qa-cut-slh-run", &bytes, &offsets, |cut| {
        Some(if cut == len {
            second.clone()
        } else {
            first.clone()
        })
    });
    assert!(bad.is_empty(), "{} offsets tried: {bad:?}", offsets.len());
    // A torn tail is what a crash leaves behind, so it should never make the file unreadable.
    assert_eq!(errors, 0);
}

/// Offsets in a long stretch: around every frame header (4 before, 12 after) and a stride.
fn sampled(starts: &[usize], from: usize, stride: usize) -> Vec<usize> {
    let end = *starts.last().unwrap();
    let mut out: Vec<usize> = (from..=end).step_by(stride).collect();
    for &s in starts.iter().filter(|&&s| s >= from) {
        out.extend(s..(s + 12).min(end + 1));
        out.extend(s.saturating_sub(4).max(from)..s);
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[test]
fn cuts_inside_an_appended_record_drop_the_whole_record() {
    let path = two_records("qa-cut-rec");
    let bytes = std::fs::read(&path).unwrap();
    let starts = frame_starts(&bytes);
    // Frames: init, slot, signer, pq, record, commit, record, commit.
    let first_end = starts[6];
    let state = |n: usize| State {
        records: [b"first".to_vec(), b"second".to_vec()][..n].to_vec(),
        slh: false,
    };
    let offsets = sampled(&starts, first_end, 89);
    let len = bytes.len();
    let (bad, errors) = bad_truncations("qa-cut-rec-run", &bytes, &offsets, |cut| {
        Some(state(if cut == len { 2 } else { 1 }))
    });
    assert_eq!(errors, 0);
    assert!(bad.is_empty(), "{} offsets tried: {bad:?}", offsets.len());
}

#[test]
fn cuts_before_the_first_commit_never_load() {
    let path = two_records("qa-cut-pre");
    let bytes = std::fs::read(&path).unwrap();
    let starts = frame_starts(&bytes);
    let mut offsets = sampled(&starts[..7], 0, 211);
    offsets.retain(|&o| o < starts[6]);
    let (bad, _) = bad_truncations("qa-cut-pre-run", &bytes, &offsets, |_| None);
    assert!(bad.is_empty(), "{} offsets tried: {bad:?}", offsets.len());
}

#[test]
fn a_cut_at_a_commit_boundary_is_a_silent_rollback_without_an_anchor() {
    // Documented behaviour: only an anchor can tell a valid older prefix from the latest file.
    let path = two_records("qa-cut-boundary");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..frame_starts(&bytes)[6]]).unwrap();
    assert_eq!(common::open(&path, PASSWORD).unwrap().len(), 1);
}

#[test]
fn a_recovery_key_typed_in_capitals_is_accepted() {
    let key = vathidb::RecoveryKey::generate();
    let upper = key.to_text().to_uppercase();
    assert_eq!(
        vathidb::RecoveryKey::parse(&upper).unwrap().to_text(),
        key.to_text()
    );
}
