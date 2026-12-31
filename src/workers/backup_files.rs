//! Backup file names: `<db>.<15-digit millis>.vathidb-backup`, with renewals beside them.

use crate::store::read_regular;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::backup::BACKUP_EXT;
use crate::VathiDbError;

/// Removes this database's temp files from failed or killed backups, once an hour old so a
/// clerk still writing one is left alone.
pub(super) fn remove_stale_temp_files(dir: &Path, db: &str) -> Result<(), VathiDbError> {
    let prefix = format!("{db}.");
    let suffix = format!(".{BACKUP_EXT}.vathidb-tmp");
    for entry in fs::read_dir(dir)?.flatten() {
        let name = name_text(&entry.file_name());
        let age = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok());
        if name.starts_with(&prefix)
            && name.ends_with(&suffix)
            && age.is_some_and(|a| a.as_secs() >= 3600)
        {
            gone_is_fine(fs::remove_file(entry.path()))?;
        }
    }
    Ok(())
}

/// A file another clerk already removed counts as removed.
pub(super) fn gone_is_fine(r: std::io::Result<()>) -> Result<(), VathiDbError> {
    match r {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Where a backup keeps the database's renewals, if the database had any.
pub(super) fn side_file(path: &Path, ext: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ext);
    PathBuf::from(name)
}

/// Files kept beside a database that a backup needs: renewal proofs, and the subject keyring
/// without which records written with `put_for` can't be read.
pub(super) const SIDE_FILES: [&str; 2] = [".renewals", ".subjects"];

/// Removes a backup and the side files saved beside it.
pub(super) fn remove_backup(backup: &Path) -> Result<(), VathiDbError> {
    gone_is_fine(fs::remove_file(backup))?;
    SIDE_FILES
        .iter()
        .try_for_each(|ext| gone_is_fine(fs::remove_file(side_file(backup, ext))))
}

/// A backup's bytes; an error names the file.
pub(super) fn read_backup(path: &Path) -> Result<Vec<u8>, VathiDbError> {
    read_regular(path)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())).into())
}

pub(super) fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

/// The time in a backup's name; None unless the name is exactly what a clerk writes, so a
/// copy the user named themselves is never taken for a backup or pruned.
pub(super) fn stamp(path: &Path) -> Option<u128> {
    let stem = path.file_stem()?.to_str()?;
    let (db, time) = stem.rsplit_once('.')?;
    let digits = time.len() >= 15 && time.bytes().all(|b| b.is_ascii_digit());
    (digits && !db.is_empty())
        .then(|| time.parse().ok())
        .flatten()
}

/// A file name as text, with each byte that is not UTF-8 written as `%XX`, so two names that
/// differ only there still differ.
pub fn name_text(name: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut out = String::new();
        for chunk in name.as_bytes().utf8_chunks() {
            out.push_str(chunk.valid());
            chunk
                .invalid()
                .iter()
                .for_each(|b| out.push_str(&format!("%{b:02X}")));
        }
        out
    }
    #[cfg(not(unix))]
    name.to_string_lossy().into_owned()
}

/// The database a backup was made from: its name before `.<millis>.<BACKUP_EXT>`.
pub fn database_of(backup: &Path) -> String {
    let stem = name_text(backup.file_stem().unwrap_or_default());
    stem.rsplit_once('.')
        .map_or(&*stem, |(db, _)| db)
        .to_string()
}

/// Backup files in `dir`, oldest first by the time in their names, whichever database they
/// are from; fails if one is dated in the future, since a planted or clock-skewed name would
/// otherwise pass as the newest backup.
pub fn backups(dir: &Path) -> Result<Vec<PathBuf>, VathiDbError> {
    let mut found: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == BACKUP_EXT) && stamp(p).is_some())
            // A pipe would block a read for good, and a link may point anywhere or nowhere.
            .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    found.sort_by_key(|p| (stamp(p), p.clone()));
    let now = now_millis();
    if let Some(bad) = found.iter().find(|p| stamp(p).is_some_and(|t| t > now)) {
        let msg = format!(
            "backup {} is dated in the future; check the clock and the backup folder",
            bad.display()
        );
        return Err(VathiDbError::Findings(msg));
    }
    Ok(found)
}

/// Whether `backup` is a copy of another database than `db`: both readable, with other salts.
pub fn of_another_database(db: &Path, backup: &Path) -> bool {
    let salt = |p: &Path| crate::store::database_salt(p).ok();
    matches!((salt(db), salt(backup)), (Some(a), Some(b)) if a != b)
}

/// The finding for a folder that holds another database's backups under the same name.
pub fn same_name_finding(backup: &Path) -> String {
    format!(
        "{} is a backup of another database with the same file name; give each its own folder",
        backup.display()
    )
}

/// The newest of `backups` (oldest first) with the oldest one's key slots, if those differ from
/// `slots`; damaged backups are skipped.
pub fn established(
    backups: &[PathBuf],
    slots: &[crate::store::KeySlot],
    slots_of: &dyn Fn(&PathBuf) -> Option<Vec<crate::store::KeySlot>>,
) -> Option<PathBuf> {
    let oldest = backups.iter().find_map(slots_of)?;
    if oldest == slots {
        return None;
    }
    backups
        .iter()
        .rev()
        .find(|p| slots_of(p).as_ref() == Some(&oldest))
        .cloned()
}
