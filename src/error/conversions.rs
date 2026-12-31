//! Standard error traits and conversions for `VathiDbError`.

use super::VathiDbError;

impl std::error::Error for VathiDbError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serde(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for VathiDbError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serde(e)
    }
}

impl From<std::io::Error> for VathiDbError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
