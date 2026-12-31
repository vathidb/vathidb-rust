//! What a watching worker saw last, kept in a file so one-off checks can compare runs too.

use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::VathiDbError;
use crate::store::{RealDisk, Storage};

/// The state saved at `path`; none if there is no file yet. A damaged file is an error, so a
/// change is never missed because the earlier state could not be read.
pub(super) fn recall<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, VathiDbError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Save `state` at `path`, replacing the file whole.
pub(super) fn remember<T: Serialize>(path: &Path, state: &T) -> Result<(), VathiDbError> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    RealDisk.create(path, &serde_json::to_vec(state)?)?;
    Ok(RealDisk.sync_parent(path)?)
}
