use super::{ACCEPT, VathiDbError};
use std::error::Error;

#[test]
fn display_messages_are_unchanged() {
    let doc = VathiDbError::DocumentExists {
        collection: "people".into(),
        key: "Pooja".into(),
    };
    assert_eq!(doc.to_string(), "document people/Pooja already exists");
    assert_eq!(
        VathiDbError::WeakPassword.to_string(),
        "password is too weak: use at least 12 characters that are hard to guess, \
         such as four or more random words"
    );
    let rolled = VathiDbError::RolledBack {
        anchored: 5,
        found: 3,
    };
    assert_eq!(
        rolled.to_string(),
        format!("rollback detected: anchor has 5 records, file has 3{ACCEPT}")
    );
    assert_eq!(
        VathiDbError::Corrupt(42).to_string(),
        "log file is corrupt at byte 42"
    );
    assert!(VathiDbError::Decrypt.source().is_none());
}

#[test]
fn wrapped_errors_convert_and_expose_source() {
    let io = std::io::Error::new(std::io::ErrorKind::NotFound, "Pooja's file is missing");
    let err = VathiDbError::from(io);
    assert_eq!(err.to_string(), "io error: Pooja's file is missing");
    let src = err
        .source()
        .and_then(|s| s.downcast_ref::<std::io::Error>());
    assert_eq!(src.map(|e| e.kind()), Some(std::io::ErrorKind::NotFound));

    let json = serde_json::from_str::<u32>("Pooja").unwrap_err();
    let want = format!("serialization error: {json}");
    let err: VathiDbError = json.into();
    assert_eq!(err.to_string(), want);
    assert!(err.source().is_some_and(|s| s.is::<serde_json::Error>()));
}
