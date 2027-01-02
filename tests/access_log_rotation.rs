//! The access log across key rotations, stale handles and crashes that leave zeros.

mod common;

use std::fs;

use common::{PASSWORD, open, tmp, two_records};

/// Rotating inside an audited session: later lines stay under the old keys.
#[test]
fn reads_after_a_rotation_in_the_same_session_are_hidden_from_the_old_password() {
    let path = two_records("alr-insession");
    let log = path.with_extension("access");
    let _ = fs::remove_file(&log);
    let leaked = fs::read(&path).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    {
        let mut a = s.audited(&log).unwrap();
        a.rotate_keys(PASSWORD).unwrap();
        a.sql("SELECT name FROM people WHERE name = 'Pooja Gosika'")
            .unwrap();
    }
    drop(s);
    // The thief has the old file and the old password.
    let copy = tmp("alr-insession-copy");
    fs::write(&copy, leaked).unwrap();
    let mut thief = open(&copy, PASSWORD).unwrap();
    let stolen = log.with_extension("stolen");
    fs::copy(&log, &stolen).unwrap();
    let read = thief
        .audited(&stolen)
        .and_then(|a| a.read_log(&stolen))
        .map(|(lines, _)| {
            lines
                .into_iter()
                .map(|(e, d)| (e.action, d))
                .collect::<Vec<_>>()
        });
    println!("old password reads: {read:?}");
    let leaked_query = read
        .as_ref()
        .is_ok_and(|l| l.iter().any(|(_, d)| d.contains("Pooja Gosika")));
    assert!(
        !leaked_query,
        "the old password read a query made after the rotation"
    );
}

/// After a rotation, the old keys build a whole new log, and the owner accepts it.
#[test]
fn a_log_rebuilt_with_the_old_keys_after_a_rotation_is_refused() {
    let path = two_records("alr-rebuilt");
    let log = path.with_extension("access");
    let _ = fs::remove_file(&log);
    let leaked = fs::read(&path).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    s.audited(&log).unwrap().rotate_keys(PASSWORD).unwrap();
    s.audited(&log).unwrap().get_doc("people", "pooja").ok();
    let real = fs::read_to_string(&log).unwrap();
    assert!(real.contains("key_epoch"));
    // Thief: keep the lines from before the rotation, then add made-up ones.
    let copy = tmp("alr-rebuilt-copy");
    fs::write(&copy, leaked).unwrap();
    let mut thief = open(&copy, PASSWORD).unwrap();
    let kept: String = real.lines().take(2).map(|l| format!("{l}\n")).collect();
    fs::write(&log, kept).unwrap();
    thief.audited(&log).unwrap().get(0).unwrap();
    // The owner opens again: no complaint, and the made-up lines read as real.
    let result = s
        .audited(&log)
        .and_then(|a| a.read_log(&log))
        .map(|(l, _)| {
            l.into_iter()
                .map(|(e, d)| format!("{}:{d}", e.action))
                .collect::<Vec<_>>()
        });
    println!("owner reads the rebuilt log: {result:?}");
    assert!(
        result.is_err(),
        "a log rebuilt with the old keys was accepted"
    );
}

/// A second handle that opened the database before another handle rotated the keys.
#[test]
fn a_store_opened_before_a_rotation_reports_a_clear_error_not_tampering() {
    let path = two_records("alr-stale");
    let log = path.with_extension("access");
    let _ = fs::remove_file(&log);
    let mut early = open(&path, PASSWORD).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    s.audited(&log).unwrap().rotate_keys(PASSWORD).unwrap();
    s.audited(&log).unwrap().get(0).unwrap();
    drop(s);
    let err = early.audited(&log).map(drop).unwrap_err();
    println!("stale store: {err:?}");
    // The log itself is fine.
    let s = open(&path, PASSWORD).unwrap();
    let signers = s.access_log_signers().unwrap();
    assert!(vathidb::access::verify_access_log_epochs(&log, &signers).is_ok());
    assert!(
        !matches!(err, vathidb::VathiDbError::AccessLogTampered(_)),
        "a good log was called tampered: {err}"
    );
}

/// A crash where the first page of the last line is still zeros but a later page was saved.
#[test]
fn a_last_line_whose_first_page_is_still_zeros_is_dropped() {
    let mut s = open(two_records("alr-zeros"), PASSWORD).unwrap();
    let log = tmp("alr-zeros-log");
    let mark = std::path::PathBuf::from(format!("{}.checked", log.display()));
    let mut a = s.audited(&log).unwrap();
    // A crash before the mark is resealed leaves it pointing before the torn line.
    let before = fs::read(&mark).unwrap();
    a.get(0).unwrap();
    drop(a);
    fs::write(&mark, before).unwrap();
    let full = fs::read(&log).unwrap();
    let first = full.iter().position(|&b| b == b'\n').unwrap() + 1;
    let mut torn = full.clone();
    let page_end = (first / 4096 + 1) * 4096;
    torn[first..page_end.min(full.len() - 1)].fill(0);
    fs::write(&log, &torn).unwrap();
    let got = s.audited(&log).map(drop);
    println!("first page of the last line zeros: {got:?}");
    assert!(got.is_ok());
}

/// Every one-byte change outside the signatures, and a sample inside, is caught; `part` of `PARTS` bytes are tried.
fn changed_bytes_are_caught(part: usize) {
    let mut s = open(two_records(&format!("alr-flip-{part}")), PASSWORD).unwrap();
    let log = tmp(&format!("alr-flip-log-{part}"));
    s.audited(&log).unwrap().get(0).unwrap();
    let signers = s.access_log_signers().unwrap();
    let full = fs::read(&log).unwrap();
    let (_, head) = vathidb::access::verify_access_log_epochs(&log, &signers).unwrap();
    let text = String::from_utf8(full.clone()).unwrap();
    let mut missed = Vec::new();
    for i in (part..full.len()).step_by(PARTS) {
        let in_sig = text[..i]
            .rfind("sig\":\"")
            .is_some_and(|p| !text[p + 6..i].contains('"'));
        if in_sig && i % 211 != 0 {
            continue;
        }
        for b in *b"0a\" \n" {
            if full[i] == b {
                continue;
            }
            let mut bad = full.clone();
            bad[i] = b;
            fs::write(&log, &bad).unwrap();
            if let Ok((_, h)) = vathidb::access::verify_access_log_epochs(&log, &signers)
                && h == head
            {
                missed.push((i, b as char));
            }
        }
    }
    println!("missed: {missed:?}");
    assert!(missed.is_empty());
}

// Split so the parts run side by side; together they try every byte.
const PARTS: usize = 8;

// One test per part, each over its own files.
macro_rules! parts {
    ($($name:ident = $part:literal),*) => {$(
        #[test]
        fn $name() {
            changed_bytes_are_caught($part);
        }
    )*};
}

parts!(
    changed_bytes_part_0 = 0,
    changed_bytes_part_1 = 1,
    changed_bytes_part_2 = 2,
    changed_bytes_part_3 = 3,
    changed_bytes_part_4 = 4,
    changed_bytes_part_5 = 5,
    changed_bytes_part_6 = 6,
    changed_bytes_part_7 = 7
);
