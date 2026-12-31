//! Legacy JSON files (format versions 1 and 2): read-only, upgraded to the log on the next write.

use serde::{Deserialize, Serialize};

use crate::VathiDbError;
use crate::chain::Record;
use crate::crypto::KdfParams;

/// Version 1 had no `kdf` field and always used the default Argon2id settings.
const V1: u32 = 1;
/// Version 2 added the `kdf` field.
const V2: u32 = 2;

#[derive(Serialize, Deserialize)]
/// The JSON document stored on disk.
pub struct FileFormat {
    /// Format version, 1 or 2.
    pub version: u32,
    /// Hex Argon2id salt.
    pub salt: String,
    /// Argon2id settings; absent in version 1 files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
    /// Hex public keys allowed to sign records.
    pub trusted_signers: Vec<String>,
    /// Hex HMAC-SHA256 over the header.
    pub tag: String,
    /// The hash-chained records.
    pub records: Vec<Record>,
}

/// Parse a store file, rejecting unknown versions and unsafe Argon2id settings.
pub fn parse(bytes: &[u8]) -> Result<FileFormat, VathiDbError> {
    let f: FileFormat = serde_json::from_slice(bytes).map_err(|_| VathiDbError::NotADatabase)?;
    match (f.version, &f.kdf) {
        (V1, None) => {}
        (V2, Some(kdf)) => kdf.validate()?,
        (V2, None) => return Err(VathiDbError::InvalidKdf("missing".into())),
        (v, _) => return Err(VathiDbError::UnsupportedFormat(v)),
    }
    // Open and the audit both read these files through here, so both refuse the same records.
    if let Some(i) = f
        .records
        .iter()
        .position(|r| !super::replay::record_allowed(r))
    {
        return Err(VathiDbError::Corrupt(i as u64));
    }
    Ok(f)
}

/// The Argon2id settings a file uses (version 1 files always used the minimum).
pub fn kdf_of(f: &FileFormat) -> KdfParams {
    f.kdf.unwrap_or(KdfParams::MINIMUM)
}
