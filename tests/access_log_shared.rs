//! The access log after a crash in the middle of a line, and with several sessions writing it.

mod common;

use std::fs;
use std::path::PathBuf;

use common::{PASSWORD, two_records};
use vathidb::VathiDbError;
use vathidb::access::verify_access_log;

fn log_path(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vathidb-{name}-{}.access", std::process::id()));
    let _ = fs::remove_file(&p);
    p
}

#[test]
fn a_line_cut_short_anywhere_is_dropped_and_logging_goes_on() {
    let mut s = common::open(two_records("access-torn"), PASSWORD).unwrap();
    let log = log_path("access-torn");
    s.audited(&log).unwrap().get(0).unwrap();
    let signer = s.owner_identity().public();
    let full = fs::read(&log).unwrap();
    let first = full.iter().position(|&b| b == b'\n').unwrap() + 1;
    // A line reaches the disk before its mark does, so a crash that cuts it leaves no mark over it.
    let mark = format!("{}.checked", log.display());
    // Cut inside the second line: just after its start, in the middle, and before the bracket.
    for cut in [first + 1, (first + full.len()) / 2, full.len() - 2] {
        fs::write(&log, &full[..cut]).unwrap();
        let _ = fs::remove_file(&mark);
        assert_eq!(verify_access_log(&log, &signer).unwrap().1.count, 1);
        s.audited(&log).unwrap().get(1).unwrap();
        let (events, _) = verify_access_log(&log, &signer).unwrap();
        let actions: Vec<_> = events.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(actions, ["open", "open", "get"], "cut at {cut}");
    }
    // Only the newline is missing: the line is whole, so it stays.
    fs::write(&log, &full[..full.len() - 1]).unwrap();
    let _ = fs::remove_file(&mark);
    s.audited(&log).unwrap();
    assert_eq!(verify_access_log(&log, &signer).unwrap().1.count, 3);
}

#[test]
fn a_damaged_line_that_is_not_the_unfinished_last_one_is_still_tampering() {
    let mut s = common::open(two_records("access-damaged"), PASSWORD).unwrap();
    let log = log_path("access-damaged");
    s.audited(&log).unwrap().get(0).unwrap();
    let text = fs::read_to_string(&log).unwrap();
    let cut_first = &text[10..];
    let cut_but_ended = format!("{}\n", &text[..text.len() - 10]);
    for (bad, at) in [(cut_first, 0), (cut_but_ended.as_str(), 1)] {
        fs::write(&log, bad).unwrap();
        let err = s.audited(&log).err().unwrap();
        assert!(
            matches!(err, VathiDbError::AccessLogTampered(n) if n == at),
            "{err}"
        );
        assert_eq!(fs::read_to_string(&log).unwrap(), bad, "left as it was");
    }
}

#[test]
fn several_sessions_share_one_log() {
    let db = two_records("access-shared");
    let log = log_path("access-shared");
    std::thread::scope(|t| {
        for _ in 0..4 {
            t.spawn(|| {
                let mut s = common::open(&db, PASSWORD).unwrap();
                let mut a = s.audited(&log).unwrap();
                (0..5).for_each(|i| drop(a.get(i % 2).unwrap()));
            });
        }
    });
    let mut s = common::open(&db, PASSWORD).unwrap();
    let a = s.audited(&log).unwrap();
    let (lines, head) = a.read_log(&log).unwrap();
    assert_eq!(head.count, 4 * 6 + 1);
    let gets = lines.iter().filter(|(e, _)| e.action == "get");
    assert!(
        gets.clone()
            .all(|(_, detail)| detail == "0" || detail == "1")
    );
    assert_eq!(gets.count(), 20);
}

#[test]
fn a_log_emptied_while_a_session_runs_is_noticed() {
    let mut s = common::open(two_records("access-emptied"), PASSWORD).unwrap();
    let log = log_path("access-emptied");
    let mut a = s.audited(&log).unwrap();
    a.get(0).unwrap();
    fs::write(&log, b"").unwrap();
    assert!(matches!(
        a.get(1).err(),
        Some(VathiDbError::AccessLogTampered(2))
    ));
}

#[test]
fn another_file_given_as_the_log_is_refused_and_left_alone() {
    let mut s = common::open(two_records("access-wrong"), PASSWORD).unwrap();
    let notes = log_path("access-wrong");
    let text = b"Pooja's only copy of something important";
    fs::write(&notes, text).unwrap();
    assert!(matches!(
        s.audited(&notes).map(drop),
        Err(VathiDbError::AccessLogTampered(0))
    ));
    assert_eq!(fs::read(&notes).unwrap(), text);
    let _ = fs::remove_file(&notes);
}

#[test]
fn after_a_key_rotation_a_leaked_copy_can_neither_read_nor_add_to_the_log() {
    let path = common::two_records("access-rotated");
    let log = path.with_extension("access");
    let _ = std::fs::remove_file(&log);
    let leaked = std::fs::read(&path).unwrap();
    let mut s = common::open(&path, common::PASSWORD).unwrap();
    s.audited(&log)
        .unwrap()
        .rotate_keys(common::PASSWORD)
        .unwrap();
    let mut a = s.audited(&log).unwrap();
    a.get_doc("people", "pooja").ok();
    let (lines, _) = a.read_log(&log).unwrap();
    let actions: Vec<_> = lines.iter().map(|(e, _)| e.action.as_str()).collect();
    assert_eq!(
        actions,
        ["open", "rotate_keys", "key_epoch", "open", "get_doc"]
    );
    assert_eq!(lines[4].1, "people/pooja");
    drop(a);
    drop(s);
    let copy = common::tmp("access-rotated-copy");
    std::fs::write(&copy, leaked).unwrap();
    let mut thief = common::open(&copy, common::PASSWORD).unwrap();
    assert!(thief.audited(&log).is_err());
}

#[cfg(unix)]
#[test]
fn the_log_and_lock_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let path = common::two_records("access-private");
    let log = path.with_extension("access");
    let _ = std::fs::remove_file(&log);
    let mut s = common::open(&path, common::PASSWORD).unwrap();
    s.audited(&log).unwrap();
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    for file in [log, std::path::PathBuf::from(lock)] {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{} is {mode:o}", file.display());
    }
}

#[test]
fn a_new_database_is_saved_before_its_first_audited_session() {
    let path = common::tmp("access-new");
    let log = path.with_extension("access");
    let _ = std::fs::remove_file(&log);
    let mut early = common::open(&path, common::PASSWORD).unwrap();
    let mut late = common::open(&path, common::PASSWORD).unwrap();
    early.audited(&log).unwrap();
    drop(early);
    let pooja = late.owner_identity();
    assert!(
        late.put(&pooja, b"Pooja").is_err(),
        "the other program saved first"
    );
    drop(late);
    let mut s = common::open(&path, common::PASSWORD).unwrap();
    s.audited(&log).unwrap().get(0).unwrap_err();
}
