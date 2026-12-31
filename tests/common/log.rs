//! Read and rewrite the append-only log as JSON entries, for tests that tamper with files.
//! Binary entries are shown as JSON and written back in binary.

use std::path::Path;

use serde_json::Value;

use vathidb::encoding::crc32;

const MAGIC_LEN: usize = 8;

/// Length of each frame header: 12 bytes when headers carry their own checksum, 8 before.
pub fn header_len(bytes: &[u8]) -> usize {
    let labels = vathidb::Labels::ALL;
    if labels
        .iter()
        .any(|l| bytes.starts_with(l.checked_log_magic()))
    {
        12
    } else {
        assert!(
            labels.iter().any(|l| bytes.starts_with(l.log_magic())),
            "not a log file"
        );
        8
    }
}

/// Every entry in the log, in order.
pub fn read_entries(path: &Path) -> Vec<Value> {
    let bytes = std::fs::read(path).unwrap();
    let header = header_len(&bytes);
    let mut pos = MAGIC_LEN;
    let mut out = Vec::new();
    while pos + header <= bytes.len() {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        let start = pos + header;
        out.push(vathidb::store::entry_to_json(&bytes[start..start + len]).unwrap());
        pos = start + len;
    }
    out
}

/// Replace the log with these entries, with valid frames and checksums; the magic is kept.
pub fn write_entries(path: &Path, entries: &[Value]) {
    write_frames(path, entries, false);
}

/// Write frames for `entries`; `json` keeps JSON payloads, as logs of format 7 or older hold.
fn write_frames(path: &Path, entries: &[Value], json: bool) {
    let mut bytes = std::fs::read(path).unwrap()[..MAGIC_LEN].to_vec();
    let checked = header_len(&bytes) == 12;
    for e in entries {
        // An entry no encoding can hold is written as JSON, which a binary log refuses.
        let binary = (!json)
            .then(|| vathidb::store::entry_from_json(e).ok())
            .flatten();
        let payload = binary.unwrap_or_else(|| serde_json::to_vec(e).unwrap());
        let mut header = (payload.len() as u32).to_le_bytes().to_vec();
        header.extend(crc32::hash(&payload).to_le_bytes());
        if checked {
            header.extend(crc32::hash(&header).to_le_bytes());
        }
        bytes.extend(header);
        bytes.extend(payload);
    }
    std::fs::write(path, bytes).unwrap();
}

/// Read, change and rewrite the entries of a JSON log (format 7 or older) as JSON.
pub fn edit_json_entries(path: &Path, change: impl FnOnce(&mut Vec<Value>)) {
    let mut entries = read_entries(path);
    change(&mut entries);
    write_frames(path, &entries, true);
}

/// Read, change and rewrite the entries.
pub fn edit_entries(path: &Path, change: impl FnOnce(&mut Vec<Value>)) {
    let mut entries = read_entries(path);
    change(&mut entries);
    write_entries(path, &entries);
}

/// Index of the n-th entry of this type (`"record"`, `"commit"`, ...).
pub fn nth_of(entries: &[Value], kind: &str, n: usize) -> usize {
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e["type"] == kind)
        .nth(n)
        .map(|(i, _)| i)
        .unwrap()
}
