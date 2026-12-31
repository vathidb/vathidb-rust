//! Error types.

use std::fmt;

/// Every way a vathidb operation can fail.
#[derive(Debug)]
pub enum VathiDbError {
    /// Argon2id or HKDF could not produce a key.
    KeyDerivation,
    /// AES-GCM could not encrypt.
    Encrypt,
    /// Wrong key or the ciphertext was changed.
    Decrypt,
    /// A new password is too short or too easy to guess.
    WeakPassword,
    /// The header tag did not match.
    Authentication,
    /// Argon2id settings are missing, weaker than the safe minimum, or abusively large.
    InvalidKdf(String),
    /// The file was written by an incompatible version.
    UnsupportedFormat(u32),
    /// The log is damaged somewhere before its last entry.
    Corrupt(u64),
    /// The file is empty, or does not start like a vathidb database.
    NotADatabase,
    /// An access log line is changed, removed, reordered or not signed by this database.
    AccessLogTampered(u64),
    /// A value that cannot be used as an index key, such as NaN.
    InvalidKey(String),
    /// A collection name or document key is empty, too long, or has control characters.
    InvalidName(String),
    /// A document with this key already exists in the collection.
    DocumentExists {
        /// Collection name.
        collection: String,
        /// Document key.
        key: String,
    },
    /// No live document has this key in the collection.
    DocumentNotFound {
        /// Collection name.
        collection: String,
        /// Document key.
        key: String,
    },
    /// A query that could not be parsed.
    InvalidQuery(String),
    /// A search on a field that has no full-text index.
    NoTextIndex {
        /// Collection name.
        collection: String,
        /// Field path.
        path: String,
    },
    /// The rollback witness refused to store an anchor, or answered with something unexpected.
    Witness(String),
    /// The rollback anchor's tag does not match this database's key: someone changed it.
    AnchorTampered,
    /// The anchor is signed by a later owner that this file's owner handed over to: the file is
    /// a copy from before a key rotation.
    AnchorFromNewerKeys,
    /// Plain record data may not start with the bytes reserved for document operations.
    ReservedPrefix,
    /// The database needs its key file as well as the password.
    KeyFileRequired,
    /// A key file was given, but the database opens with the password alone.
    KeyFileNotUsed,
    /// A recovery key was given, but the database has none.
    NoRecoveryKey,
    /// A password-only change was asked of a database that uses a key file.
    KeyFileInUse,
    /// A record's author is not on the trusted list.
    UntrustedSigner(String),
    /// A record is signed by a key that was retired before it.
    RetiredSigner(String),
    /// A signer's post-quantum keys are weaker than required, or than keys it already has.
    WeakSigner(String),
    /// The current owner identity can't be retired; rotate the keys first.
    OwnerCannotRetire,
    /// A record's signature is invalid.
    BadSignature(u64),
    /// Post-quantum signing is required, but a record's author had no ML-DSA key.
    NotPostQuantum(u64),
    /// The file has fewer records than the anchor saw: an older copy was restored.
    RolledBack {
        /// Records the anchor last saw.
        anchored: u64,
        /// Records in the file now.
        found: u64,
    },
    /// The file has fewer signer keys than the anchor saw: an older copy was restored.
    SettingsRolledBack {
        /// Which keys: trusted signers, ML-DSA keys or SLH-DSA keys.
        what: &'static str,
        /// How many the anchor last saw.
        anchored: u64,
        /// How many the file has now.
        found: u64,
    },
    /// The record the anchor points at is different: history was replaced.
    HistoryMismatch(u64),
    /// A recovery key, share or key file that is not well formed.
    BadSecret(String),
    /// Problems a background worker found, in its own words.
    Findings(String),
    /// The tamper drill changed a copy of the file and the keyless audit did not notice.
    TamperUndetected {
        /// Index of the changed frame.
        frame: u64,
        /// Bit changed within that frame's payload.
        bit: u64,
    },
    /// A record does not link to the one before it.
    BrokenChain(u64),
    /// The last record's signed time is this many milliseconds ahead of the clock, so a new
    /// record would have to take it; fix the clock or check that record.
    TimeAhead(u64),
    /// This subject's key was destroyed with `Store::shred`, so its records can't be read.
    Shredded(String),
    /// The subject keyring file is gone, though records were written for a subject.
    KeyringMissing,
    /// Data over a size the format can hold; refused before anything is written.
    TooLarge(String),
    /// The subject keyring file is damaged or belongs to another database.
    KeyringCorrupt,
    /// The subject keyring file is older than the log says it should be: put back from a backup.
    KeyringOutdated,
    /// A renewal does not match the records or the owner's keys.
    Renewal,
    /// This signer may not write here: its grant names other collections, or it is the owner.
    NotPermitted(String),
    /// k-of-n owner signing is on and this change needs the council's approval of this action.
    ApprovalNeeded(String),
    /// Another process changed the database after this one opened it.
    Conflict,
    /// The change is saved and in force, but the anchor could not be updated.
    SavedNotAnchored(String),
    /// A new recovery key is in the file, but saving did not finish; this error carries the key.
    NewKeyNotFinished(Box<crate::crypto::RecoveryKey>, String),
    /// No record has this id.
    NotFound(u64),
    /// The file is not valid JSON for this format.
    Serde(serde_json::Error),
    /// Reading or writing the file failed.
    Io(std::io::Error),
}

/// How to get past a rollback error when the older copy was put back on purpose.
const ACCEPT: &str = "; if a backup or older copy was put back on purpose, or a copy of this \
    database was written to, accept this file with `vathidb accept-restore <file>` (with a \
    rollback witness, first remove this database's anchor on each witness)";

impl VathiDbError {
    /// The new recovery key a `NewKeyNotFinished` error carries.
    pub fn recovery_key(&self) -> Option<&crate::crypto::RecoveryKey> {
        match self {
            VathiDbError::NewKeyNotFinished(key, _) => Some(key),
            _ => None,
        }
    }

    /// True for the errors `OpenOptions::accept_older_copy` lets through.
    pub fn is_older_copy(&self) -> bool {
        matches!(
            self,
            VathiDbError::RolledBack { .. }
                | VathiDbError::SettingsRolledBack { .. }
                | VathiDbError::HistoryMismatch(_)
                | VathiDbError::AnchorFromNewerKeys
        )
    }
}

impl fmt::Display for VathiDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use VathiDbError::*;
        match self {
            KeyDerivation => f.write_str("key derivation failed"),
            Encrypt => f.write_str("encryption failed"),
            Decrypt => f.write_str("decryption failed (wrong password or tampered data)"),
            WeakPassword => f.write_str(
                "password is too weak: use at least 12 characters that are hard to guess, \
                 such as four or more random words",
            ),
            Authentication => f.write_str("wrong password or tampered file header"),
            InvalidKdf(why) => write!(f, "invalid Argon2id settings: {why}"),
            UnsupportedFormat(v) => write!(f, "unsupported file format version {v}"),
            NotADatabase => f.write_str("the file is empty or is not a vathidb database"),
            Corrupt(at) => write!(f, "log file is corrupt at byte {at}"),
            AccessLogTampered(n) => write!(f, "access log is tampered at line {n}"),
            InvalidKey(why) => write!(f, "invalid index key: {why}"),
            InvalidName(why) => write!(f, "invalid name: {why}"),
            DocumentExists { collection, key } => {
                write!(f, "document {collection}/{key} already exists")
            }
            DocumentNotFound { collection, key } => {
                write!(f, "document {collection}/{key} not found")
            }
            InvalidQuery(why) => write!(f, "invalid query: {why}"),
            NoTextIndex { collection, path } => write!(
                f,
                "{collection} has no full-text index on {path}; create one with create_text_index"
            ),
            Witness(why) => write!(f, "rollback witness: {why}"),
            AnchorTampered => f.write_str(
                "the rollback anchor was changed by someone without this database's key",
            ),
            AnchorFromNewerKeys => f.write_str(
                "the rollback anchor was saved under keys from after this copy: a key rotation happened since",
            ),
            ReservedPrefix => {
                f.write_str("record data starts with the prefix reserved for documents")
            }
            KeyFileRequired => {
                f.write_str("this database needs its key file as well as the password")
            }
            NoRecoveryKey => f.write_str("this database has no recovery key"),
            KeyFileNotUsed => {
                f.write_str("this database does not use a key file; open it without one")
            }
            KeyFileInUse => f.write_str(
                "this database uses a key file; give the key file too (rotate_keys_with_key_file, \
                 or use_key_file to change the password with it)",
            ),
            UntrustedSigner(who) => write!(f, "signer {who} is not trusted by this database"),
            RetiredSigner(who) => write!(f, "signer {who} was retired and can no longer sign"),
            WeakSigner(who) => write!(
                f,
                "signer {who} signs with weaker post-quantum keys than required; upgrade it, or sign with Identity::at_level if it was upgraded"
            ),
            OwnerCannotRetire => {
                f.write_str("the current owner identity can't be retired; rotate the keys first")
            }
            BadSignature(id) => write!(f, "invalid signature on record {id}"),
            NotPostQuantum(id) => write!(f, "record {id} has no post-quantum signature"),
            RolledBack { anchored, found } => write!(
                f,
                "rollback detected: anchor has {anchored} records, file has {found}{ACCEPT}"
            ),
            SettingsRolledBack {
                what,
                anchored,
                found,
            } => write!(
                f,
                "rollback detected: anchor has {anchored} {what}, file has {found}{ACCEPT}"
            ),
            HistoryMismatch(id) => write!(
                f,
                "history mismatch at record {id}: the file's history differs from the anchor{ACCEPT}"
            ),
            BrokenChain(id) => write!(f, "hash chain broken at record {id}"),
            TimeAhead(ms) => write!(f, "the last record's time is {ms} ms ahead of the clock"),
            Shredded(s) => write!(
                f,
                "no key for subject {s}: it was destroyed with shred, or this record was not \
                 written for {s}"
            ),
            TooLarge(what) => write!(f, "too large: {what}"),
            KeyringMissing => f.write_str(
                "the subject keyring file is missing; restore it from a backup before writing \
                 for any subject, or every earlier subject's records stay unreadable",
            ),
            KeyringCorrupt => f.write_str("the subject keyring is damaged or from another database"),
            KeyringOutdated => f.write_str(
                "the subject keyring is older than the log: a copy from before a shred or a new subject",
            ),
            Renewal => f.write_str(
                "a renewal does not match the records or the owner's keys; `renew` sets such lines aside",
            ),
            NotPermitted(k) => write!(f, "signer {k} may not write this"),
            ApprovalNeeded(a) => write!(f, "this change needs k council members to sign: {a}"),
            SavedNotAnchored(e) => write!(
                f,
                "the change is saved and in force, but the anchor was not updated ({e}); the next write updates it"
            ),
            NewKeyNotFinished(_, e) => write!(
                f,
                "the new recovery key is in the file, but saving did not finish ({e}); take the key from this error and write again"
            ),
            Conflict => f.write_str(
                "the database was changed by another program since it was opened; open it again",
            ),
            NotFound(id) => write!(f, "record {id} not found"),
            TamperUndetected { frame, bit } => write!(
                f,
                "tamper drill: a change at frame {frame}, bit {bit} was not detected"
            ),
            BadSecret(why) | Findings(why) => f.write_str(why),
            Serde(e) => write!(f, "serialization error: {e}"),
            Io(e) => write!(f, "io error: {e}"),
        }
    }
}

mod conversions;

#[cfg(test)]
mod tests;
