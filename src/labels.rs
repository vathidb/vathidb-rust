//! The name built into the file format: `vathidb` for new databases, `toshi` for older ones.

use crate::VathiDbError;

const CURRENT: &str = "vathidb";
const LEGACY: &str = "toshi";

/// Which name a database's keys, signatures and headers are bound to. It is fixed when the
/// database is created, because changing it would change every key and signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Labels {
    /// Databases created before the rename.
    #[default]
    Legacy,
    /// Databases created by VathiDB.
    Current,
}

impl Labels {
    /// The name itself.
    pub fn name(self) -> &'static str {
        match self {
            Labels::Legacy => LEGACY,
            Labels::Current => CURRENT,
        }
    }

    /// Read the name stored in a file; files without one are legacy.
    pub fn from_tag(tag: Option<&str>) -> Result<Self, VathiDbError> {
        match tag {
            None | Some(LEGACY) => Ok(Labels::Legacy),
            Some(CURRENT) => Ok(Labels::Current),
            Some(_) => Err(VathiDbError::Corrupt(0)),
        }
    }

    /// The name to store in a file; legacy files store none.
    pub fn tag(self) -> Option<String> {
        (self == Labels::Current).then(|| CURRENT.to_string())
    }

    /// `"<name> <purpose>"`, the label for one key derivation or signature.
    pub fn label(self, purpose: &str) -> Vec<u8> {
        format!("{} {purpose}", self.name()).into_bytes()
    }

    /// First bytes of a log file whose frame headers have no checksum of their own.
    pub fn log_magic(self) -> &'static [u8; 8] {
        match self {
            Labels::Legacy => b"TOSHILOG",
            Labels::Current => b"VATHILOG",
        }
    }

    /// First bytes of a log file whose frame headers carry their own checksum.
    pub fn checked_log_magic(self) -> &'static [u8; 8] {
        match self {
            Labels::Legacy => b"TOSHILG2",
            Labels::Current => b"VATHILG2",
        }
    }

    /// First bytes of a document operation inside a record.
    pub fn doc_magic(self) -> &'static [u8] {
        match self {
            Labels::Legacy => b"\0TOSHI-DOC1",
            Labels::Current => b"\0VATHIDB-DOC1",
        }
    }

    /// Both name sets, for readers that accept either.
    pub const ALL: [Labels; 2] = [Labels::Current, Labels::Legacy];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_labels_keep_their_exact_bytes() {
        assert_eq!(
            Labels::Legacy.label("v1 encryption"),
            b"toshi v1 encryption"
        );
        assert_eq!(
            Labels::Current.label("v1 encryption"),
            b"vathidb v1 encryption"
        );
        assert_eq!(Labels::from_tag(None).unwrap(), Labels::Legacy);
        assert_eq!(
            Labels::from_tag(Labels::Current.tag().as_deref()).unwrap(),
            Labels::Current
        );
        assert!(Labels::from_tag(Some("other")).is_err());
    }
}
