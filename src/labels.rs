//! The name built into the file format: every key, signature and header is bound to `vathidb`.

use crate::VathiDbError;

const NAME: &str = "vathidb";

/// The name a database's keys, signatures and headers are bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Labels {
    /// The only name: `vathidb`.
    #[default]
    Current,
}

impl Labels {
    /// The name itself.
    pub fn name(self) -> &'static str {
        NAME
    }

    /// Read the name stored in a file; any other name, or none, is refused.
    pub fn from_tag(tag: Option<&str>) -> Result<Self, VathiDbError> {
        match tag {
            Some(NAME) => Ok(Labels::Current),
            // A changed or missing name is a change to the file, as it would break every tag.
            _ => Err(VathiDbError::Authentication),
        }
    }

    /// The name to store in a file.
    pub fn tag(self) -> Option<String> {
        Some(NAME.to_string())
    }

    /// `"vathidb <purpose>"`, the label for one key derivation or signature.
    pub fn label(self, purpose: &str) -> Vec<u8> {
        format!("{NAME} {purpose}").into_bytes()
    }

    /// First bytes of a version 7 log file, whose frame headers have no checksum of their own.
    pub fn log_magic(self) -> &'static [u8; 8] {
        b"VATHILOG"
    }

    /// First bytes of a version 8 log file, whose frame headers carry their own checksum.
    pub fn checked_log_magic(self) -> &'static [u8; 8] {
        b"VATHILG2"
    }

    /// First bytes of a document operation inside a record.
    pub fn doc_magic(self) -> &'static [u8] {
        b"\0VATHIDB-DOC1"
    }

    /// Every name set a reader accepts.
    pub const ALL: [Labels; 1] = [Labels::Current];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_carry_the_vathidb_name() {
        assert_eq!(
            Labels::Current.label("v1 encryption"),
            b"vathidb v1 encryption"
        );
        assert_eq!(
            Labels::from_tag(Labels::Current.tag().as_deref()).unwrap(),
            Labels::Current
        );
        assert!(Labels::from_tag(None).is_err());
        assert!(Labels::from_tag(Some("other")).is_err());
    }
}
