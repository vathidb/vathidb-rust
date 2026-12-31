//! Signer watcher: who may write, and who did, checked without the password.

mod common;

use common::{PASSWORD, two_records};
use vathidb::signing::{Identity, Level};
use vathidb::workers::{SignerWatch, Worker};

fn key_text(key: [u8; 32]) -> String {
    hex::encode(key)
}

#[test]
fn new_signers_and_records_are_reported() {
    let path = two_records("sw-report");
    let mut w = SignerWatch::new(&path);
    assert_eq!(w.run().unwrap(), "ok: 1 signer(s)");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let guest = Identity::generate();
    s.trust(&guest.public()).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja").unwrap();
    let msg = w.run().unwrap();
    assert!(msg.contains(&format!("{} +1 record(s)", key_text(pooja.public_key()))));
    assert!(msg.contains(&format!("new signer {}", key_text(guest.public_key()))));
}

#[test]
fn a_signer_off_the_allow_list_is_a_problem() {
    let path = two_records("sw-allow");
    let pooja = common::open(&path, PASSWORD).unwrap().owner_identity();
    let stranger = Identity::generate().public_key();
    let err = SignerWatch::new(&path)
        .allow(vec![stranger])
        .run()
        .unwrap_err();
    assert!(err.to_string().contains("not on the allow-list"));
    assert!(
        SignerWatch::new(&path)
            .allow(vec![pooja.public_key()])
            .run()
            .is_ok()
    );
}

#[test]
fn a_signer_that_disappears_is_a_problem() {
    let path = two_records("sw-gone");
    let old = std::fs::read(&path).unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.trust(&Identity::generate().public()).unwrap();
    let mut w = SignerWatch::new(&path);
    w.run().unwrap();
    std::fs::write(&path, old).unwrap();
    assert!(w.run().unwrap_err().to_string().contains("disappeared"));
}

#[test]
fn a_signer_raised_to_a_higher_level_is_news_not_a_problem() {
    let path = two_records("sw-upgrade");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let laptop = Identity::generate().at_level(Level::Standard);
    s.trust(&laptop.public()).unwrap();
    let mut w = SignerWatch::new(&path);
    w.run().unwrap();
    s.upgrade_signer(&laptop.at_level(Level::High)).unwrap();
    let msg = w.run().unwrap();
    assert!(msg.contains("moved to a higher level"), "{msg}");
    assert!(w.run().is_ok());
}
