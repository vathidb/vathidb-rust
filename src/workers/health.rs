//! Health monitor: catches the slow problems before they become outages.

use crate::store::read_regular;
use std::fs;
use std::path::PathBuf;

use super::Worker;
use super::backup_files::{backups, database_of, of_another_database, same_name_finding};
use crate::VathiDbError;
use crate::store::temp_path;

/// Checks file permissions, leftover temp files, size limits and backup freshness.
/// It reads only file metadata, so it is cheap to run often and needs no password.
pub struct Health {
    db: PathBuf,
    max_bytes: Option<u64>,
    backup_dir: Option<PathBuf>,
    last_len: Option<u64>,
}

impl Health {
    /// Watch the database at `db`.
    pub fn new(db: impl Into<PathBuf>) -> Self {
        Health {
            db: db.into(),
            max_bytes: None,
            backup_dir: None,
            last_len: None,
        }
    }

    /// Report a problem once the file grows past `bytes`.
    pub fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes);
        self
    }

    /// Report a problem when the newest backup in `dir` is older than the database.
    pub fn backups(mut self, dir: impl Into<PathBuf>) -> Self {
        self.backup_dir = Some(dir.into());
        self
    }

    fn problems(&self, meta: &fs::Metadata) -> Result<Vec<String>, VathiDbError> {
        let mut found = Vec::new();
        if !meta.is_file() {
            found.push("not a regular file, so not a database".into());
        } else if meta.len() < crate::store::log::MAGIC_LEN as u64 {
            found.push(format!(
                "{} bytes is too short to be a database",
                meta.len()
            ));
        }
        if let Some(mode) = loose_mode(meta) {
            found.push(format!("readable by other users (mode {mode:o})"));
        }
        if open_folder(&self.db) {
            found.push("its folder can be written by anyone, so the file can be replaced".into());
        }
        if temp_path(&self.db).exists() && !crate::store::lock::busy(&self.db) {
            found.push("leftover temp file from an interrupted write".into());
        }
        if let Some(max) = self.max_bytes.filter(|&m| meta.len() > m) {
            found.push(format!("{} bytes is over the {max} byte limit", meta.len()));
        }
        if let Some(dir) = &self.backup_dir {
            let name = super::backup_files::name_text(self.db.file_name().unwrap_or_default());
            let mut mine = backups(dir)?.into_iter().filter(|b| database_of(b) == name);
            match mine.next_back() {
                None => found.push("no backups yet".into()),
                Some(b) if of_another_database(&self.db, &b) => found.push(same_name_finding(&b)),
                // A database rewritten with the same bytes, such as one put back, is not newer.
                Some(b)
                    if fs::metadata(&b)?.modified()? < meta.modified()? && !same(&b, &self.db)? =>
                {
                    found.push("newest backup is older than the database".into())
                }
                Some(_) => {}
            }
        }
        Ok(found)
    }
}

/// True if `backup` holds exactly the bytes of `db`; sizes are compared first.
fn same(backup: &std::path::Path, db: &std::path::Path) -> Result<bool, VathiDbError> {
    if fs::metadata(backup)?.len() != fs::metadata(db)?.len() {
        return Ok(false);
    }
    Ok(read_regular(backup)? == read_regular(db)?)
}

impl Worker for Health {
    fn name(&self) -> &'static str {
        "health"
    }

    fn run(&mut self) -> Result<String, VathiDbError> {
        let meta = fs::metadata(&self.db)?;
        let problems = self.problems(&meta)?;
        if !problems.is_empty() {
            return Err(VathiDbError::Findings(problems.join("; ")));
        }
        let len = meta.len();
        let grown = len.saturating_sub(self.last_len.unwrap_or(len));
        self.last_len = Some(len);
        Ok(format!("ok: {len} bytes (+{grown}), private"))
    }
}

/// Loose permission bits of the file at `path`, if any.
pub(super) fn loose_mode_of(path: &std::path::Path) -> Option<u32> {
    fs::metadata(path).ok().as_ref().and_then(loose_mode)
}

/// Whether anyone may add or replace files in the database's folder: writable by others and
/// without the sticky bit that limits renames to each file's owner.
#[cfg(unix)]
fn open_folder(db: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    // The folder that really holds the file, behind any link.
    let real = db.canonicalize().unwrap_or_else(|_| db.to_path_buf());
    let dir = match real.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    fs::metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o1002 == 0o002)
}

#[cfg(not(unix))]
fn open_folder(_: &std::path::Path) -> bool {
    false
}

/// Permission bits that let group or others read or write, if any.
#[cfg(unix)]
fn loose_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

#[cfg(not(unix))]
fn loose_mode(_: &fs::Metadata) -> Option<u32> {
    None
}
