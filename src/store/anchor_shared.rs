//! An anchor shared behind an `Arc`, so its owner keeps a handle to it.

use super::anchor::{Anchor, Prove, Valid};
use crate::VathiDbError;

/// A shared anchor, so the caller can keep a handle, such as a witness's `last_cosignature`.
impl<A: Anchor + Sync + ?Sized> Anchor for std::sync::Arc<A> {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        (**self).load(salt)
    }
    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        (**self).save(salt, data)
    }
    fn save_proven(&self, salt: &[u8], data: &str, prove: Prove<'_>) -> Result<(), VathiDbError> {
        (**self).save_proven(salt, data, prove)
    }
    fn load_valid(&self, salt: &[u8], valid: Valid<'_>) -> Result<Option<String>, VathiDbError> {
        (**self).load_valid(salt, valid)
    }
    fn names(&self) -> Vec<String> {
        (**self).names()
    }
}
