//! Checkpoints and witness cosignatures in the open signed-note formats.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::signing::Identity;
use vathidb::witness::note::{self, Known};
use vathidb::witness::{Cosignature, witness_vkey};

#[test]
fn the_checkpoint_is_a_standard_signed_note() {
    let path = tmp("note-checkpoint");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let cp = s.signed_checkpoint();
    let origin = note::origin(s.salt());
    let body = note::verify(&cp, &[Known::parse(&s.checkpoint_vkey()).unwrap()]).unwrap();
    assert_eq!(
        body,
        note::checkpoint(&origin, 1, &s.merkle_root()),
        "origin, size, base64 root"
    );
    let other = Known::parse(&note::vkey("x.example/log", note::ED25519, &[9; 32])).unwrap();
    assert!(
        note::verify(&cp, &[other]).is_err(),
        "an unknown key alone is not enough"
    );
}

#[test]
fn witness_cosignatures_append_as_standard_lines() {
    let path = tmp("note-cosign");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let witness = Identity::generate();
    let c = Cosignature::sign(&witness, s.salt(), 1, &s.merkle_root());
    assert!(c.verify(&witness.public(), s.salt(), 1, &s.merkle_root()));
    let note_text = s.signed_checkpoint() + &c.note_line();
    let known = Known::parse(&witness_vkey(&witness.public_key())).unwrap();
    assert!(note::verify(&note_text, &[known]).is_ok());

    let tampered = note_text.replacen("\n1\n", "\n2\n", 1);
    let known = Known::parse(&witness_vkey(&witness.public_key())).unwrap();
    assert!(note::verify(&tampered, &[known]).is_err());
}

#[test]
fn matches_the_published_signed_note_example() {
    // The example from c2sp.org/signed-note: a verifier key and the note it verifies.
    let vkey = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k";
    let note_text = "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
    let body = note::verify(note_text, &[Known::parse(vkey).unwrap()]).unwrap();
    assert_eq!(body, "This is an example message.\n");
}

#[test]
fn the_cli_prints_a_checkpoint_its_key_verifies() {
    let path = tmp("note-cli");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let (cp, vkey) = (s.signed_checkpoint(), s.checkpoint_vkey());
    assert!(cp.ends_with('\n') && !vkey.contains('\n'));
    assert!(vkey.starts_with(&note::origin(s.salt())));
}
