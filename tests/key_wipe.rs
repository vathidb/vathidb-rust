//! Every type that holds a secret key wipes it from memory when dropped.

use vathidb::crypto::{Key, Keys};
use vathidb::signing::{Identity, pq::PqKey, slh::SlhKey};
use vathidb::{KeyFile, RecoveryKey};
use zeroize::ZeroizeOnDrop;

fn wipes<T: ZeroizeOnDrop>() {}

#[test]
fn every_secret_key_type_is_wiped_on_drop() {
    wipes::<Key>();
    wipes::<Keys>();
    wipes::<KeyFile>();
    wipes::<RecoveryKey>();
    wipes::<Identity>();
    wipes::<PqKey>();
    wipes::<SlhKey>();
}

// Fails to build if a dependency's zeroize feature is ever turned off.
#[test]
fn library_signing_keys_are_wiped_on_drop() {
    wipes::<ed25519_dalek::SigningKey>();
    wipes::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
    wipes::<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>();
    wipes::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>();
}

// The outer record cipher keeps a copy of its key and wipes it; Cargo.toml turns on the same feature for the inner one.
#[test]
fn record_ciphers_are_wiped_on_drop() {
    wipes::<chacha20poly1305::XChaCha20Poly1305>();
}
