//! Key files: 256 random bits kept in a file, needed together with the password to unlock.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use zeroize::Zeroizing;

use super::secret::Secret256;
use crate::VathiDbError;

/// First line of every key file, so a wrong file is named as such.
const HEADER: &str = "vathidb key file v1";
/// A key file is a few dozen bytes; anything larger is not one.
const MAX_LEN: u64 = 256;

/// A key file's secret; wiped from memory when dropped.
pub struct KeyFile(Secret256);

impl zeroize::ZeroizeOnDrop for KeyFile {}

impl KeyFile {
    /// A new random key file secret.
    pub fn generate() -> Self {
        KeyFile(Secret256::generate())
    }

    pub(super) fn from_bytes(bytes: &[u8; 32]) -> Self {
        KeyFile(Secret256::from_bytes(bytes))
    }

    /// The file's text: the header line, then 64 hex digits.
    pub fn to_text(&self) -> Zeroizing<String> {
        // Reserved at full length up front, so no partial copy of the key is freed unwiped.
        let hex = self.0.to_hex();
        let mut out = Zeroizing::new(String::with_capacity(HEADER.len() + hex.len() + 2));
        out.push_str(HEADER);
        out.push('\n');
        out.push_str(&hex);
        out.push('\n');
        out
    }

    /// Read a key file's text.
    pub fn parse(text: &str) -> Result<Self, VathiDbError> {
        let mut lines = text.lines();
        let bad = || VathiDbError::BadSecret("not a vathidb key file".into());
        if lines.next() != Some(HEADER) {
            return Err(bad());
        }
        let secret = lines.next().and_then(|l| Secret256::from_hex(l.trim()));
        match (secret, lines.next()) {
            (Some(s), None) => Ok(KeyFile(s)),
            _ => Err(bad()),
        }
    }

    /// Write to a new file that only this user can read; an existing file is never replaced.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), VathiDbError> {
        write_private(path.as_ref(), &self.to_text())
    }

    /// Read a key file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, VathiDbError> {
        Self::parse(&read_small(path.as_ref(), MAX_LEN)?)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        self.0.bytes()
    }
}

/// Write `text` to a new file only this user can read; an existing file is never replaced.
pub(super) fn write_private(path: &Path, text: &str) -> Result<(), VathiDbError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(path)?;
    // A half-written file would block the next try, which never replaces a file.
    file.write_all(text.as_bytes())
        .and_then(|_| file.sync_all())
        .inspect_err(|_| _ = std::fs::remove_file(path))?;
    Ok(())
}

/// The first `max` bytes of a small text file; empty if they are not text, so the caller's
/// parser names the file as the wrong kind instead of giving an encoding error.
pub(super) fn read_small(path: &Path, max: u64) -> Result<Zeroizing<String>, VathiDbError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(usize::try_from(max).unwrap_or(4096)));
    fs::File::open(path)?.take(max).read_to_end(&mut bytes)?;
    let text = std::str::from_utf8(&bytes).unwrap_or_default();
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips_and_rejects_other_files() {
        let k = KeyFile::generate();
        assert_eq!(KeyFile::parse(&k.to_text()).unwrap().bytes(), k.bytes());
        assert!(KeyFile::parse("hello").is_err());
        assert!(KeyFile::parse(&format!("{HEADER}\nabcd\n")).is_err());
        assert!(KeyFile::parse(&format!("{}extra\n", k.to_text().as_str())).is_err());
    }
}
