//! The access log's last line must be exactly what was signed.

mod common;

use std::fs;

use common::{PASSWORD, two_records};
use vathidb::access::verify_access_log;

#[test]
fn a_changed_last_line_is_caught_even_when_its_signed_fields_are_intact() {
    let mut s = common::open(two_records("access-extra"), PASSWORD).unwrap();
    let log = std::env::temp_dir().join(format!(
        "vathidb-access-extra-{}.access",
        std::process::id()
    ));
    let _ = fs::remove_file(&log);
    let mut a = s.audited(&log).unwrap();
    a.get(0).unwrap();
    let signer = s.owner_identity().public();
    assert!(verify_access_log(&log, &signer).is_ok());
    let original = fs::read_to_string(&log).unwrap();
    let mut lines: Vec<String> = original.lines().map(String::from).collect();
    let last = lines.pop().unwrap();
    let edits = [
        last.replacen('{', r#"{"note":"added by Pooja Gosika's neighbour","#, 1),
        last.replacen(',', ", ", 1),
    ];
    for changed in edits {
        let text = lines
            .iter()
            .chain([&changed])
            .map(|l| format!("{l}\n"))
            .collect::<String>();
        fs::write(&log, text).unwrap();
        assert!(
            verify_access_log(&log, &signer).is_err(),
            "accepted: {changed}"
        );
    }
}
