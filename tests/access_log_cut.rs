//! An access log cut back below its sealed mark is refused.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;

#[test]
fn an_access_log_cut_below_its_sealed_mark_is_refused() {
    let db = tmp("access-cut-db");
    let mut s = open(&db, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja Gosika").unwrap();
    let log = tmp("access-cut.log");
    let _ = std::fs::remove_file(format!("{}.checked", log.display()));
    for _ in 0..3 {
        s.audited(&log).unwrap().get(0).unwrap();
    }
    let bytes = std::fs::read(&log).unwrap();
    let last = bytes[..bytes.len() - 1]
        .iter()
        .rposition(|&b| b == b'\n')
        .unwrap()
        + 1;
    std::fs::write(&log, &bytes[..last]).unwrap();
    assert!(matches!(
        s.audited(&log).map(drop),
        Err(VathiDbError::AccessLogTampered(_))
    ));
}
