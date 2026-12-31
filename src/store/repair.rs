//! Repair after a crash that left damage the open can't pass over: cut the log back to its last
//! good commit, keeping the damaged file aside.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::lock::FileLock;
use super::storage::{self, RealDisk, create_fresh};
use super::{audit_bytes, log};
use crate::VathiDbError;

/// What `repair` did.
pub struct Repaired {
    /// Bytes kept: the log up to its last good commit.
    pub kept: u64,
    /// Bytes cut off from the damage on.
    pub dropped: u64,
    /// Where the damaged file was kept, byte for byte.
    pub saved_as: PathBuf,
}

/// Cut the log at `path` back to the last commit before its first damaged frame; `None` if
/// nothing is damaged. Records committed after the damage are given up, and an anchor that saw
/// them still refuses the file until the copy is accepted on purpose.
pub fn repair(path: &Path) -> Result<Option<Repaired>, VathiDbError> {
    // Through a link the real file is repaired, as open reads it, and the link stays a link.
    let real = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let path = real.as_path();
    // Checked before the lock, so a mistyped name leaves no lock file behind.
    if !path.is_file() {
        return Err(VathiDbError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no database at {}", path.display()),
        )));
    }
    let _lock = FileLock::acquire(path)?;
    let bytes = fs::read(path)?;
    let at = match log::parse(&bytes) {
        Ok(_) => return Ok(None),
        Err(VathiDbError::Corrupt(at)) if at as usize > log::MAGIC_LEN => at as usize,
        Err(e) => return Err(e),
    };
    let kept = audit_bytes(&bytes[..at])?.committed_len;
    let (saved_as, mut copy) = damaged_copy(path)?;
    copy.write_all(&bytes)?;
    copy.sync_all()?;
    storage::replace(&RealDisk, path, &bytes[..kept as usize])?;
    Ok(Some(Repaired {
        kept,
        dropped: bytes.len() as u64 - kept,
        saved_as,
    }))
}

/// A new `<file>.damaged` file, or `.damaged.1`, `.damaged.2` and on, never one an earlier
/// repair left, as that holds the records it cut.
fn damaged_copy(path: &Path) -> Result<(PathBuf, fs::File), VathiDbError> {
    for n in 0..1000 {
        let mut name = path.as_os_str().to_owned();
        name.push(match n {
            0 => ".damaged".to_owned(),
            n => format!(".damaged.{n}"),
        });
        let name = PathBuf::from(name);
        if fs::symlink_metadata(&name).is_err() {
            return Ok((name.clone(), create_fresh(&name, 0o600)?));
        }
    }
    Err(VathiDbError::Io(std::io::Error::other(
        "too many damaged copies beside the database; move some away",
    )))
}
