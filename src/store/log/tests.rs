//! Unit tests for the log file format.

use super::*;
use crate::store::storage::RealDisk;
use std::fs;

fn tmp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vathidb-log-{name}-{}", std::process::id()))
}

fn log(frames: Frames, payloads: &[&[u8]]) -> Vec<u8> {
    let mut out = frames.magic(Labels::Current).to_vec();
    payloads.iter().for_each(|p| out.extend(frames.frame(p)));
    out
}

fn count(bytes: &[u8]) -> Result<usize, VathiDbError> {
    parse(bytes).map(|f| f.len())
}

#[test]
fn round_trip_and_append() {
    let p = tmp("rt");
    let (end, _) = create(
        &RealDisk,
        &p,
        Labels::Current,
        &[b"a".to_vec(), b"bb".to_vec()],
    )
    .unwrap();
    let more = framed(Frames::Checked, &[b"ccc".to_vec()]);
    append(&RealDisk, &p, end.len(), &more).unwrap();
    let bytes = fs::read(&p).unwrap();
    assert_eq!(Frames::of(&bytes), Some((Frames::Checked, Labels::Current)));
    let payloads: Vec<_> = parse(&bytes)
        .unwrap()
        .into_iter()
        .map(|f| f.payload)
        .collect();
    assert_eq!(
        payloads,
        vec![b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()]
    );
    let _ = fs::remove_file(&p);
}

#[test]
fn a_cut_short_or_zero_filled_end_is_ignored() {
    for frames in [Frames::Plain, Frames::Checked] {
        let full = log(frames, &[b"{first}", b"{second}"]);
        for cut in 1..full.len() - log(frames, &[b"{first}"]).len() {
            assert_eq!(
                count(&full[..full.len() - cut]).unwrap(),
                1,
                "{frames:?} cut {cut}"
            );
        }
        let mut zeroed = full.clone();
        zeroed[full.len() - MIN_ZEROS..].fill(0);
        assert_eq!(count(&zeroed).unwrap(), 1, "{frames:?}");
    }
    let mut zero_header = log(Frames::Checked, &[b"{first}"]);
    zero_header.extend([0; 20]);
    assert_eq!(count(&zero_header).unwrap(), 1);
}

#[test]
fn checked_frames_report_every_flipped_bit() {
    let full = log(Frames::Checked, &[b"{first}", b"{second}"]);
    for bit in MAGIC_LEN * 8..full.len() * 8 {
        let mut bad = full.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(
            matches!(parse(&bad), Err(VathiDbError::Corrupt(_))),
            "bit {bit}"
        );
    }
}

#[test]
fn plain_frames_report_damage_before_the_last_frame() {
    let full = log(Frames::Plain, &[b"{first}", b"{second}"]);
    let mut bad = full.clone();
    bad[MAGIC_LEN + 8] ^= 1;
    assert!(matches!(parse(&bad), Err(VathiDbError::Corrupt(_))));
}

#[test]
fn a_lost_page_of_a_few_bytes_from_a_sector_boundary_is_a_crash() {
    for lost in 1..MIN_ZEROS {
        // A second frame sized so the file ends `lost` bytes past a 512-byte boundary.
        let first = log(Frames::Checked, &[b"{first}"]);
        let header = Frames::Checked.frame(b"").len();
        let len = (2 * 512 + lost) - first.len() - header;
        let full = log(Frames::Checked, &[b"{first}", &vec![b'x'; len]]);
        assert_eq!(full.len() % 512, lost);
        let mut lost_page = full.clone();
        lost_page[full.len() - lost..].fill(0);
        assert_eq!(count(&lost_page).unwrap(), 1, "{lost} byte(s) lost");
        // Not on a boundary, the last frame ending in zeros is still lost, as if cut short.
        let mut grown = log(Frames::Checked, &[b"{first}", &vec![b'x'; len + 9]]);
        let n = grown.len();
        grown[n - lost..].fill(0);
        assert_eq!(count(&grown).unwrap(), 1, "{lost} zeros inside a sector");
        // Zeros in an earlier frame are damage.
        let mut inside = full.clone();
        inside[MAGIC_LEN + header] = 0;
        assert!(count(&inside).is_err());
    }
}
