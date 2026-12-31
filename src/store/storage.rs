//! File I/O behind a trait, so tests can swap in a disk that loses or damages writes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::VathiDbError;

/// The file operations a store uses; `RealDisk` is the default.
pub trait Storage: Send + Sync {
    /// The whole file.
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;
    /// `len` bytes at `offset`; the default reads the whole file.
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let all = self.read(path)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let range = all.get(start..start.saturating_add(len));
        range
            .map(<[u8]>::to_vec)
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }
    /// The file's length, or `None` if it does not exist.
    fn size(&self, path: &Path) -> io::Result<Option<u64>>;
    /// Write `bytes` at `offset` in an existing file.
    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()>;
    /// Truncate or extend an existing file.
    fn set_len(&self, path: &Path, len: u64) -> io::Result<()>;
    /// Make earlier writes to the file durable.
    fn sync_data(&self, path: &Path) -> io::Result<()>;
    /// Make the file durable without writing to it, so a read-only file can be synced too.
    fn sync_for_read(&self, path: &Path) -> io::Result<()> {
        self.sync_data(path)
    }
    /// Replace the file with `bytes` by writing and syncing a temp file, then renaming it.
    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    /// Make a rename in the file's directory durable.
    fn sync_parent(&self, path: &Path) -> io::Result<()>;
}

/// The local filesystem.
pub struct RealDisk;

impl Storage for RealDisk {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        read_regular(path)
    }

    fn read_at(&self, path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut f = File::open(path)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0; len];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn size(&self, path: &Path) -> io::Result<Option<u64>> {
        match fs::metadata(path) {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let mut f = open_write(path)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(bytes)
    }

    fn set_len(&self, path: &Path, len: u64) -> io::Result<()> {
        open_write(path)?.set_len(len)
    }

    fn sync_data(&self, path: &Path) -> io::Result<()> {
        open_write(path)?.sync_data()
    }

    fn sync_for_read(&self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }

    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let tmp = temp_path(path);
        let written = create_private(&tmp).and_then(|mut f| {
            keep_owner(&f, path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, path)
        });
        // A half-written temp file would hold on to the space a full disk needs back.
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written
    }

    fn sync_parent(&self, path: &Path) -> io::Result<()> {
        // A no-op where directories can't be synced. A bare file name lives in the current folder.
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // Folders that can't be opened or synced at all are fine; other errors are reported.
        let Ok(d) = File::open(dir) else {
            return Ok(());
        };
        match d.sync_all() {
            Err(e)
                if !matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Err(e)
            }
            _ => Ok(()),
        }
    }
}

fn open_write(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).open(path)
}

/// Durably replace the file at `path`, so a crash leaves either the old or the new contents.
pub fn replace(disk: &dyn Storage, path: &Path, bytes: &[u8]) -> Result<(), VathiDbError> {
    disk.create(path, bytes)?;
    Ok(disk.sync_parent(path)?)
}

/// `<name>.vathidb-tmp`: appended to the whole name so it can never clash with the user's files.
pub fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".vathidb-tmp");
    PathBuf::from(name)
}

/// Give the new file `f` the owner, group and group access of the file it replaces, so a
/// command run as another user (such as root) never takes a database away from its owner.
/// Access for others is never added. Another user's file is refused, as the new file would
/// take it from its owner; group access is kept only where the group could be kept too.
fn keep_owner(f: &File, old: &Path) -> io::Result<()> {
    // A side file made for the first time takes the owner of its database.
    let side = [".renewals", ".subjects"].iter().find_map(|ext| {
        let name = old.as_os_str().to_str()?.strip_suffix(ext)?;
        fs::symlink_metadata(old)
            .is_err()
            .then(|| PathBuf::from(name))
    });
    let old = side.as_deref().unwrap_or(old);
    #[cfg(unix)]
    if let Some(meta) = fs::symlink_metadata(old).ok().filter(|m| m.is_file()) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
        if fchown(f, Some(meta.uid()), Some(meta.gid())).is_err() {
            let _ = fchown(f, None, Some(meta.gid()));
        }
        let now = f.metadata()?;
        if now.uid() != meta.uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} belongs to user {}: only that user (or root) can rewrite it",
                    old.display(),
                    meta.uid()
                ),
            ));
        }
        let group = if now.gid() == meta.gid() { 0o060 } else { 0 };
        // The owner's own bits are kept as they were, so a read-only file stays read-only.
        f.set_permissions(fs::Permissions::from_mode(meta.mode() & (group | 0o600)))?;
    }
    #[cfg(not(unix))]
    let _ = (f, old);
    Ok(())
}

/// Create an owner-only file; a leftover file or symlink at `path` is removed, never followed.
fn create_private(path: &Path) -> io::Result<File> {
    create_fresh(path, 0o600)
}

/// A new file at `path` with Unix `mode`; anything already there, such as a planted link, is
/// removed first and never followed.
pub(crate) fn create_fresh(path: &Path, mode: u32) -> io::Result<File> {
    if let Err(e) = fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

/// Read a file only if it is a regular file: opening a pipe or a device would wait forever.
pub fn read_regular(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let path = path.as_ref();
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    fs::read(path)
}
