//! Databases a witness operator enrolled: each salt's owner key, given by the owner out of band,
//! so a stranger who reads the salt can't claim the database at the witness first.

use std::path::{Path, PathBuf};

use crate::VathiDbError;
use crate::encoding::is_lower_hex;

/// `<dir>/<salt>.owner`, holding the owner key in hex.
fn path(dir: &Path, salt: &[u8]) -> PathBuf {
    dir.join(format!("{}.owner", hex::encode(salt)))
}

/// Record `owner` (hex) as the owner of the database with `salt`; replaces an earlier one.
pub fn enrol(dir: &Path, salt: &[u8], owner: &str) -> Result<(), VathiDbError> {
    if salt.is_empty() || owner.len() != 64 || !is_lower_hex(owner) {
        return Err(VathiDbError::Witness(
            "an enrolment is a salt and a 64-digit owner key in lower-case hex".into(),
        ));
    }
    std::fs::create_dir_all(dir)?;
    crate::store::replace(&crate::store::RealDisk, &path(dir, salt), owner.as_bytes())
}

/// The owner enrolled for `salt`, if any; a damaged file is refused, never ignored.
pub(crate) fn enrolled(dir: &Path, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
    match std::fs::read_to_string(path(dir, salt)) {
        Ok(text) if text.len() == 64 && is_lower_hex(&text) => Ok(Some(text)),
        Ok(_) => Err(VathiDbError::Witness(format!(
            "the enrolment for {} is damaged",
            hex::encode(salt)
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
