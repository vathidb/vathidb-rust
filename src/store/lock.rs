//! Cross-process lock, so two programs writing the same database never undo each other's commits.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::VathiDbError;

/// An exclusive lock on `<database>.lock` and on the database file itself, held while opening
/// or changing the database and released when dropped.
pub struct FileLock {
    _files: Vec<File>,
}

impl FileLock {
    /// Wait until no other process holds the lock for this database, then take it. The
    /// database file is locked too, so deleting the lock file never lets two writers in.
    pub fn acquire(db: &Path) -> Result<Self, VathiDbError> {
        let path = lock_path(db);
        let mut files = Vec::new();
        match lock_at(&path, true) {
            Ok(file) => files.push(file),
            // In a folder this user can't write, the database file's lock still keeps writers apart.
            Err(VathiDbError::Io(e)) if cfg!(unix) && cannot_write(&e) && db.is_file() => {}
            Err(VathiDbError::Io(e)) => return Err(named(&path, e)),
            Err(e) => return Err(e),
        }
        // On Windows a lock blocks this program's own writes, and an open file can't be deleted.
        if cfg!(unix) && std::fs::exists(db)? {
            files.push(lock_at(db, false)?);
        }
        Ok(FileLock { _files: files })
    }
}

/// Lock the file at `path`, starting again if it was replaced meanwhile.
fn lock_at(path: &Path, create: bool) -> Result<File, VathiDbError> {
    // A pipe or device would block the open for good, waiting for the other end.
    if let Ok(meta) = std::fs::metadata(path)
        && !meta.is_file()
    {
        let msg = format!("{} is not a regular file", path.display());
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg).into());
    }
    loop {
        let file = match create {
            true => private(path)?,
            false => File::open(path)?,
        };
        file.lock()?;
        if same_file(&file, path) {
            return Ok(file);
        }
    }
}

/// Open or create an owner-only file: another user who could open it could hold its lock. A
/// file already there is made owner-only if it is ours.
pub(crate) fn private(path: &Path) -> Result<File, VathiDbError> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = options.mode(0o600).open(path)?;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    Ok(options.open(path)?)
}

/// True if the error means this user may not create or write files here.
fn cannot_write(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{PermissionDenied, ReadOnlyFilesystem};
    matches!(e.kind(), PermissionDenied | ReadOnlyFilesystem)
}

/// The same error, naming the file it was about.
fn named(path: &Path, e: std::io::Error) -> VathiDbError {
    std::io::Error::new(e.kind(), format!("{}: {e}", path.display())).into()
}

/// True if `file` is the file at `path` now.
#[cfg(unix)]
fn same_file(file: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (file.metadata(), std::fs::metadata(path)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// Elsewhere an open file can't be deleted, so it is always still at its path.
#[cfg(not(unix))]
fn same_file(_: &File, _: &Path) -> bool {
    true
}

/// The lock file sits next to the database: `<database>.lock`.
/// True if another program holds the database's lock now: it is writing, so its temp file is
/// no sign of a crash.
pub(crate) fn busy(db: &Path) -> bool {
    File::open(lock_path(db))
        .is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
}

fn lock_path(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}
