//! Known-answer tests for the record crypto path.
// These exact values pin format v7 behaviour: if one changes, old files stop opening.

use vathidb::Labels;
use vathidb::chain::Record;
use vathidb::crypto::padding::{pad, padded_len, unpad};
use vathidb::crypto::{Key, Keys, LAYERED, decrypt, decrypt_layered, encrypt, encrypt_layered};

const ROOT: [u8; 32] = [0x11; 32];
const SALT: [u8; 16] = [0x22; 16];
const ID: u64 = 3;
const ENC_KEY: &str = "19d135f8c27d777f96e865f46ebb978c838d8a931a26135531fab488c310bf42";
const RECORD_KEY: &str = "3cf50ef8c845efd77997def686ab833a95b2488732e70d7fcff61d43ba5c6dbe";
const AAD: &str = "76617468696462207265636f72642076327c64623d32323232323232323232323232323232323232\
                   323232323232323232323232327c69643d33";
const SIGNED: &str = "76617468696462207265636f72642076327c64623d32323232323232323232323232323232323232\
                      323232323232323232323232327c6369706865723d6165732d3235362d67636d2b78636861636861\
                      32302d706f6c79313330357c337c3434343434343434343434343434343434343434343434343434\
                      34343434343434343434343434343434343434343434343434343434343434343434343434347c30\
                      3066667c333333333333333333333333333333333333333333333333333333333333333333333333\
                      33333333333333333333333333333333333333333333333333333333";
const HASH: &str = "332fd7b55fe12afa1ebb393620f8b1061eb081bfb1108018b6e80a94d94f537b";
/// Nonces and tags added by AES-256-GCM, and by AES-256-GCM inside XChaCha20-Poly1305.
const AEAD_OVERHEAD: usize = 12 + 16;
const LAYERED_OVERHEAD: usize = 24 + 16 + AEAD_OVERHEAD;

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn key(s: &str) -> Key {
    Key::from_bytes(unhex(s).try_into().unwrap())
}

/// Keys hold no readable bytes, so two keys match when one decrypts what the other encrypted.
fn assert_same_key(a: &Key, b: &Key) {
    let ct = encrypt(a, b"Pooja", b"").unwrap();
    assert_eq!(*decrypt(b, &ct, b"").unwrap(), b"Pooja");
}

fn aad() -> Vec<u8> {
    Record::aad(Labels::Current.name(), &SALT, ID)
}

fn record() -> Record {
    Record {
        id: ID,
        prev_hash: "44".repeat(32),
        ciphertext: "00ff".into(),
        author: "33".repeat(32),
        signature: "ab".repeat(64),
        pq_signature: Some("cd".into()),
        slh_signature: Some("ef".into()),
        db: Some(hex::encode(SALT)),
        labels: Labels::Current.tag(),
        cipher: Some(LAYERED.into()),
        time: None,
        kept_hash: None,
        kept_at: None,
    }
}

#[test]
fn aad_bytes() {
    assert_eq!(aad(), unhex(AAD));
}

#[test]
fn record_subkey() {
    let keys = Keys::from_root(&ROOT, &SALT, Labels::Current).unwrap();
    let derived = keys.record_key(&aad()).unwrap();
    assert_same_key(&derived, &key(RECORD_KEY));
    assert_same_key(&key(ENC_KEY).subkey(&aad()).unwrap(), &key(RECORD_KEY));
    let other = encrypt(&keys.record_key(b"other").unwrap(), b"Pooja", b"").unwrap();
    assert!(decrypt(&key(RECORD_KEY), &other, b"").is_err());
}

#[test]
fn signed_message_and_hash() {
    let r = record();
    assert_eq!(r.signed_message(), unhex(SIGNED));
    assert_eq!(hex::encode(r.hash()), HASH);
}

#[test]
fn aead_round_trips_with_fixed_overheads() {
    let k = key(RECORD_KEY);
    for data in [&b""[..], b"from Pooja Gosika", &[0x80; 300]] {
        let padded = pad(data);
        let layered = encrypt_layered(&k, &padded, &aad()).unwrap();
        assert_eq!(layered.len(), padded_len(data.len()) + LAYERED_OVERHEAD);
        let plain = decrypt_layered(&k, &layered, &aad()).unwrap();
        assert_eq!(&*unpad(plain).unwrap(), data);
        let single = encrypt(&k, &padded, &aad()).unwrap();
        assert_eq!(single.len(), padded.len() + AEAD_OVERHEAD);
        assert_eq!(*decrypt(&k, &single, &aad()).unwrap(), *padded);
    }
}
