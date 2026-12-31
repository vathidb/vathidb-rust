//! VathiDB: an encrypted, signed, hash-chained record store built only from standard cryptography.
//!
//! ```
//! use vathidb::merkle::verify_inclusion;
//! use vathidb::{KdfParams, Store};
//!
//! # let dir = std::env::temp_dir().join(format!("vathidb-doc-{}", std::process::id()));
//! # std::fs::create_dir_all(&dir)?;
//! let mut db = Store::options()
//!     .kdf(KdfParams::MINIMUM) // only for this example; the default is far stronger
//!     .open(dir.join("people.vathidb"), b"four random words, kept secret")?;
//! let pooja = db.owner_identity();
//! db.insert(&pooja, "people", "pooja", br#"{"name":"Pooja Gosika"}"#)?;
//! assert_eq!(&*db.get_doc("people", "pooja")?, br#"{"name":"Pooja Gosika"}"#);
//!
//! // Prove record 0 is in the database, against the root its last commit stores.
//! let proof = db.prove_record(0)?;
//! let size = db.len() as u64;
//! assert!(verify_inclusion(&db.record_hash(0)?, &proof, (0, size), &db.merkle_root()));
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod access;
pub mod btree;
pub mod chain;
pub mod crypto;
pub mod docs;
pub mod encoding;
pub mod error;
pub mod index;
#[cfg(kani)]
mod kani_proofs;
pub mod labels;
pub mod merkle;
pub mod query;
pub mod signing;
pub mod store;
pub mod witness;
pub mod workers;

pub use crypto::{KdfParams, KeyFile, RecoveryKey, RecoveryShare};
pub use error::VathiDbError;
pub use labels::Labels;
pub use store::{Anchor, Audited, FileAnchor, OpenOptions, Reader, Snapshot, Store};
