//! Repair of a log's last line after a crash: a cut write is dropped, a whole one gets its newline.

use super::Event;
use crate::VathiDbError;

/// Drop a last line with no newline that isn't a whole entry: a crash cut that write short.
/// A whole one only misses its newline, so it gets one. Text that can't be the start of an
/// entry is not a cut write: some other file was given as the log, and it is left alone.
pub(super) fn keep_whole_lines(bytes: &mut Vec<u8>, head: u64) -> Result<(), VathiDbError> {
    let end = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let whole = bytes[..end].iter().filter(|&&b| b == b'\n').count() as u64;
    // A cut write starts as the next entry would, with its own number.
    let start = format!("{{\"seq\":{},", head + whole).into_bytes();
    let tail = &bytes[end..];
    if tail.is_empty() {
        // The last line's first page may be zeros while a later page, with its newline, was saved.
        let last = bytes[..end.saturating_sub(1)]
            .iter()
            .rposition(|&b| b == b'\n');
        let last = last.map_or(0, |i| i + 1);
        if end > 0 && zeroed_start(&bytes[last..end - 1]) {
            bytes.truncate(last);
        }
        return Ok(());
    }
    if serde_json::from_slice::<Event>(tail).is_ok() {
        bytes.push(b'\n');
    } else if tail.starts_with(&start) || start.starts_with(tail) || zeroed_start(tail) {
        bytes.truncate(end);
    } else {
        return Err(VathiDbError::AccessLogTampered(head + whole));
    }
    Ok(())
}

/// A cut write whose first page was never saved: zeros, then nothing but text a line holds.
fn zeroed_start(tail: &[u8]) -> bool {
    tail.first() == Some(&0) && tail.iter().all(|&b| b == 0 || (0x20..0x7f).contains(&b))
}
