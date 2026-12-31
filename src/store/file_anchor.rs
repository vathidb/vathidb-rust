//! Anchors kept in a folder on this machine, one file per database.

use std::fs;
use std::path::{Path, PathBuf};

use super::anchor::Anchor;
use super::storage::{RealDisk, replace};
use crate::VathiDbError;

/// Stores one anchor file per database in a directory, named by the database's salt.
pub struct FileAnchor {
    dir: PathBuf,
}

impl FileAnchor {
    /// Keep anchors in `dir`, which should not be next to the database files.
    pub fn new(dir: impl AsRef<Path>) -> Self {
        FileAnchor {
            dir: dir.as_ref().to_path_buf(),
        }
    }

    fn path(&self, salt: &[u8]) -> PathBuf {
        self.dir.join(format!("{}.json", hex::encode(salt)))
    }
}

impl Anchor for FileAnchor {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        match fs::read_to_string(self.path(salt)) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        fs::create_dir_all(&self.dir)?;
        replace(&RealDisk, &self.path(salt), data.as_bytes())
    }
}
