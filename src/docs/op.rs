//! A document operation, stored as the plaintext of one encrypted record.
//!
//! Layout: `marker | action (1) | collection length (u16 LE) | key length (u16 LE) | collection | key | body`.

use crate::{Labels, VathiDbError};

/// True if `data` starts with a document marker, which plain `put` data may not.
pub fn is_reserved(data: &[u8]) -> bool {
    Labels::ALL.iter().any(|l| data.starts_with(l.doc_magic()))
}

/// Longest allowed collection name or document key, in bytes.
pub const MAX_NAME_LEN: usize = 255;

/// What an operation does to a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Create or replace the document with `body`.
    Put,
    /// Remove the document; its history stays in the chain.
    Delete,
}

/// The parts of a document operation, borrowed from the decrypted record.
#[derive(Debug, PartialEq, Eq)]
pub struct DocOp<'a> {
    /// Put or delete.
    pub action: Action,
    /// Collection name.
    pub collection: &'a str,
    /// Document key within the collection.
    pub key: &'a str,
    /// Document body; empty for a delete.
    pub body: &'a [u8],
}

impl<'a> DocOp<'a> {
    /// Serialize as record plaintext, with the marker for `labels`.
    pub fn encode(&self, labels: Labels) -> Vec<u8> {
        let mut out = labels.doc_magic().to_vec();
        out.push(match self.action {
            Action::Put => 0,
            Action::Delete => 1,
        });
        out.extend((self.collection.len() as u16).to_le_bytes());
        out.extend((self.key.len() as u16).to_le_bytes());
        out.extend(self.collection.as_bytes());
        out.extend(self.key.as_bytes());
        out.extend(self.body);
        out
    }

    /// Parse record plaintext; `None` if it is not a document operation.
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let rest = Labels::ALL
            .iter()
            .find_map(|l| bytes.strip_prefix(l.doc_magic()))?;
        let (&action, rest) = rest.split_first()?;
        let action = match action {
            0 => Action::Put,
            1 => Action::Delete,
            _ => return None,
        };
        let (lens, rest) = rest.split_at_checked(4)?;
        let clen = u16::from_le_bytes([lens[0], lens[1]]) as usize;
        let klen = u16::from_le_bytes([lens[2], lens[3]]) as usize;
        let (collection, rest) = rest.split_at_checked(clen)?;
        let (key, body) = rest.split_at_checked(klen)?;
        Some(DocOp {
            action,
            collection: std::str::from_utf8(collection).ok()?,
            key: std::str::from_utf8(key).ok()?,
            body,
        })
    }
}

/// Collection names and document keys must be 1 to 255 bytes of UTF-8 without control characters.
pub fn validate_name(name: &str) -> Result<(), VathiDbError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.chars().any(char::is_control) {
        return Err(VathiDbError::InvalidName(format!(
            "names must be 1 to {MAX_NAME_LEN} bytes with no control characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejects_other_data() {
        let op = DocOp {
            action: Action::Put,
            collection: "users",
            key: "pooja",
            body: b"{\"age\":30}",
        };
        for labels in Labels::ALL {
            assert_eq!(DocOp::decode(&op.encode(labels)), Some(DocOp { ..op }));
            assert_eq!(DocOp::decode(&labels.doc_magic()[..5]), None);
        }
        assert_eq!(DocOp::decode(b"plain record"), None);
    }

    #[test]
    fn names_are_validated() {
        assert!(validate_name("users").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name(&"x".repeat(256)).is_err());
        assert!(validate_name("bad\nname").is_err());
    }
}
