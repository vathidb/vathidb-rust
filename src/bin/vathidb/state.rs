//! Where the CLI keeps rollback anchors: a per-user folder, away from the database files.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

/// A folder setting; an empty or relative one counts as unset, or its files would land in
/// whatever folder the command runs from (the XDG base directory rules say the same).
fn folder(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|v| v.is_absolute())
}

/// Create the anchor folder and check it can be written, before a new database is made.
pub fn prepare(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let probe = dir.join(format!(".write-test-{}", std::process::id()));
    fs::write(&probe, b"")?;
    fs::remove_file(&probe)
}

/// `VATHIDB_STATE_DIR`, else the platform's per-user state folder, under `vathidb/anchors` (or the older `toshi/anchors` if only that exists).
/// None also for a relative `VATHIDB_STATE_DIR`, which would move with the current folder.
pub fn anchor_dir() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("VATHIDB_STATE_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir))
            .filter(|d| d.is_absolute())
            .map(|d| d.join("anchors"));
    }
    let base = folder("XDG_STATE_HOME")
        .or_else(|| folder("HOME").map(|h| h.join(".local/state")))
        .or_else(|| folder("LOCALAPPDATA"))?;
    let legacy = base.join("toshi").join("anchors");
    let current = base.join("vathidb").join("anchors");
    // Keep anchors made before the rename, so rollback protection carries over.
    Some(if !current.exists() && legacy.exists() {
        legacy
    } else {
        current
    })
}

/// Where `signer-check` or `key-check` (`kind`) keeps what it saw of the database at `file`,
/// so the next run reports what changed; none without a state folder.
pub fn check_memory(file: &str, kind: &str) -> Option<PathBuf> {
    let salt = vathidb::store::database_salt(std::path::Path::new(file)).ok()?;
    let checks = anchor_dir()?.with_file_name("checks");
    Some(checks.join(format!("{}.{kind}", hex::encode(salt))))
}
