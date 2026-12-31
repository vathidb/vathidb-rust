//! Tests for key slots.

use super::*;

const DB: [u8; 16] = [1; 16];
const L: Labels = Labels::Current;

#[test]
fn password_and_recovery_slots_unlock_only_with_their_secret() {
    let root = [7u8; 32];
    let rk = RecoveryKey::generate();
    let pw = wrap(&root, &DB, &Secret::Password(b"pw"), KdfParams::MINIMUM, L).unwrap();
    let rec = wrap(&root, &DB, &Secret::Recovery(&rk), KdfParams::MINIMUM, L).unwrap();
    let slots = [&pw, &rec];
    let (key, i) = unlock(&slots, &DB, &Secret::Password(b"pw"), L).unwrap();
    assert_eq!((*key, i), (root, 0));
    let (key, i) = unlock(&slots, &DB, &Secret::Recovery(&rk), L).unwrap();
    assert_eq!((*key, i), (root, 1));
    assert!(unlock(&slots, &DB, &Secret::Password(b"nope"), L).is_err());
    let other = RecoveryKey::generate();
    assert!(unlock(&slots, &DB, &Secret::Recovery(&other), L).is_err());
    assert!(unlock(&slots, &[2; 16], &Secret::Password(b"pw"), L).is_err());
}

#[test]
fn changed_settings_break_the_slot() {
    let mut pw = wrap(
        &[7; 32],
        &DB,
        &Secret::Password(b"pw"),
        KdfParams::MINIMUM,
        L,
    )
    .unwrap();
    pw.kdf = Some(KdfParams {
        iterations: 3,
        ..KdfParams::MINIMUM
    });
    assert!(unlock(&[&pw], &DB, &Secret::Password(b"pw"), L).is_err());
}

#[test]
fn a_member_slot_opens_only_with_its_member_key() {
    let root = [7u8; 32];
    let pooja = MemberKey::generate();
    let slot = wrap_member(&root, &DB, &pooja.public(), L, false).unwrap();
    slot.check().unwrap();
    let (key, _) = unlock(&[&slot], &DB, &Secret::Member(&pooja), L).unwrap();
    assert_eq!(*key, root);
    let other = MemberKey::generate();
    assert!(unlock(&[&slot], &DB, &Secret::Member(&other), L).is_err());
    assert!(unlock(&[&slot], &[2; 16], &Secret::Member(&pooja), L).is_err());
    // A changed ciphertext gives the member a different secret, so the slot stays shut.
    let mut changed = slot.clone();
    let kem = changed.kem.as_mut().unwrap();
    let flipped = if kem.starts_with('0') { "1" } else { "0" };
    kem.replace_range(..1, flipped);
    assert!(unlock(&[&changed], &DB, &Secret::Member(&pooja), L).is_err());
    let mut bare = slot.clone();
    bare.kem = None;
    assert!(bare.check().is_err());
}
