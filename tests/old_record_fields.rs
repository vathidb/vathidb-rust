//! A record from before format 5 signs no cipher, label or time, so it may carry none of them.

mod common;

use vathidb::store::audit_file;

/// A copy of an old fixture with `field` set on its first record.
fn with_field(fixture: &str, field: &str, value: serde_json::Value) -> std::path::PathBuf {
    let path = common::tmp(&format!("old-field-{fixture}-{field}"));
    std::fs::copy(format!("tests/fixtures/{fixture}"), &path).unwrap();
    common::log::edit_json_entries(&path, |e| {
        let i = e.iter().position(|x| x["type"] == "record").unwrap();
        e[i][field] = value;
    });
    path
}

#[test]
fn a_field_added_to_an_old_record_is_refused_by_open_and_audit() {
    for fixture in ["v3.log", "v4.log"] {
        for (field, value) in [
            ("cipher", "added by someone without Pooja's password".into()),
            ("labels", "vathidb".into()),
            ("time", 5.into()),
        ] {
            let path = with_field(fixture, field, value);
            assert!(
                common::open(&path, b"fixture-pw").is_err(),
                "{fixture} {field}: open"
            );
            assert!(audit_file(&path).is_err(), "{fixture} {field}: audit");
        }
    }
}

#[test]
fn old_fixtures_still_open_and_audit() {
    for fixture in ["v3.log", "v4.log"] {
        let path = common::tmp(&format!("old-field-clean-{fixture}"));
        std::fs::copy(format!("tests/fixtures/{fixture}"), &path).unwrap();
        common::log::edit_json_entries(&path, |_| {});
        assert!(
            common::open(&path, b"fixture-pw").is_ok(),
            "{fixture}: open"
        );
        assert!(audit_file(&path).is_ok(), "{fixture}: audit");
    }
}
