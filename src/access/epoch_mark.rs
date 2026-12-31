//! A mark beside the access log, sealed with the newest keys, saying the log reached the
//! newest key epoch: a log rebuilt later with older keys can't reach it, and is refused.

use std::path::{Path, PathBuf};

use crate::VathiDbError;
use std::io::Write;

use crate::crypto::{Key, mac};

const LABEL: &str = "vathidb access log epoch v1";

fn path(log: &Path) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(".epoch");
    PathBuf::from(name)
}

fn tag(key: &Key, epoch: usize, count: u64) -> Result<String, VathiDbError> {
    let text = format!("{LABEL}\0{epoch}:{count}");
    Ok(hex::encode(mac(&key.0, text.as_bytes())?))
}

/// Record that the log reached `epoch`, the newest, with `count` lines.
pub(crate) fn save(log: &Path, key: &Key, epoch: usize, count: u64) -> Result<(), VathiDbError> {
    let text = format!("{epoch} {count} {}\n", tag(key, epoch, count)?);
    let mut file = crate::store::lock::private(&path(log))?;
    file.set_len(0)?;
    file.write_all(text.as_bytes())?;
    Ok(file.sync_data()?)
}

/// Refuse a log behind what the mark sealed with the newest keys says it reached. A missing
/// mark, or one under older keys, says nothing: the keys may have rotated outside a session.
pub(crate) fn check(
    log: &Path,
    key: &Key,
    newest: usize,
    reached: (usize, u64),
) -> Result<(), VathiDbError> {
    let Ok(text) = std::fs::read_to_string(path(log)) else {
        return Ok(());
    };
    let mut parts = text.split_whitespace();
    let (Some(epoch), Some(count), Some(sealed)) = (parts.next(), parts.next(), parts.next())
    else {
        return Ok(());
    };
    let (Ok(epoch), Ok(count)) = (epoch.parse::<usize>(), count.parse::<u64>()) else {
        return Ok(());
    };
    let genuine = epoch == newest
        && tag(key, epoch, count)
            .is_ok_and(|t| crate::crypto::ct_eq(t.as_bytes(), sealed.as_bytes()));
    if genuine && (reached.0 < epoch || reached.1 < count) {
        return Err(VathiDbError::AccessLogTampered(reached.1));
    }
    Ok(())
}
