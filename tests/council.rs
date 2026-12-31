//! k-of-n owner signing: admin changes need k council members' signatures, on write and on open.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;
use vathidb::signing::Identity;
use vathidb::store::{Approval, Member, Store, audit_file, council_sign, database_salt};

/// Three members, Pooja, Gosika and Pooja Gosika, in that order.
fn members() -> Vec<Identity> {
    (1..=3u8).map(|i| Identity::from_bytes(&[i; 32])).collect()
}

fn council(s: &mut Store, k: u32) -> Vec<Identity> {
    let ids = members();
    s.set_council(ids.iter().map(Member::of).collect(), k)
        .unwrap();
    ids
}

/// The action a refused change names.
fn refused<T: std::fmt::Debug>(r: Result<T, VathiDbError>) -> String {
    match r {
        Err(VathiDbError::ApprovalNeeded(action)) => action,
        other => panic!("expected a council refusal, got {other:?}"),
    }
}

fn approval(path: &std::path::Path, ids: &[Identity], who: &[u32], action: &str) -> Approval {
    let salt = database_salt(path).unwrap();
    let signatures = who
        .iter()
        .map(|&i| council_sign(&ids[i as usize], i, &salt, action))
        .collect();
    Approval {
        action: action.to_owned(),
        signatures,
    }
}

#[test]
fn a_grant_needs_k_members_and_survives_reopen() {
    let path = tmp("council-grant");
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja's first record").unwrap();
    let ids = council(&mut s, 2);
    let pooja = Identity::from_bytes(&[9; 32]);
    let action = refused(s.trust(&pooja.public()));
    // One member alone is not enough.
    let one = approval(&path, &ids, &[0], &action);
    assert!(matches!(
        s.approve(one),
        Err(VathiDbError::ApprovalNeeded(_))
    ));
    // The same member twice still counts once.
    let twice = approval(&path, &ids, &[0, 0], &action);
    assert!(s.approve(twice).is_err());
    s.approve(approval(&path, &ids, &[0, 2], &action)).unwrap();
    s.trust(&pooja.public()).unwrap();
    let action = refused(s.grant(&pooja.public_key(), &["orders"]));
    assert!(action.starts_with("grant|"));
    s.approve(approval(&path, &ids, &[1, 2], &action)).unwrap();
    s.grant(&pooja.public_key(), &["orders"]).unwrap();
    // Records need no approval.
    s.insert(&pooja, "orders", "1", b"Pooja Gosika ordered tea")
        .unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(s.council().unwrap().k, 2);
    assert_eq!(s.council().unwrap().members.len(), 3);
    audit_file(&path).unwrap();
}

#[test]
fn a_retirement_and_a_new_council_need_the_council_in_force() {
    let path = tmp("council-retire");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::from_bytes(&[9; 32]);
    s.trust(&pooja.public()).unwrap();
    let ids = council(&mut s, 2);
    let action = refused(s.retire_signer(&pooja.public_key()));
    assert!(!s.is_retired(&pooja.public_key()));
    s.approve(approval(&path, &ids, &[0, 1], &action)).unwrap();
    s.retire_signer(&pooja.public_key()).unwrap();
    // A new council of one member needs two of the old council.
    let gosika = Identity::from_bytes(&[7; 32]);
    let action = refused(s.set_council(vec![Member::of(&gosika)], 1));
    assert!(action.starts_with("council|"));
    s.approve(approval(&path, &ids, &[1, 2], &action)).unwrap();
    s.set_council(vec![Member::of(&gosika)], 1).unwrap();
    // The old members no longer approve anything.
    let next = Identity::from_bytes(&[8; 32]);
    let action = refused(s.trust(&next.public()));
    assert!(
        s.approve(approval(&path, &ids, &[0, 1, 2], &action))
            .is_err()
    );
    let new = approval(&path, &[gosika], &[0], &action);
    s.approve(new).unwrap();
    s.trust(&next.public()).unwrap();
    drop(s);
    open(&path, PASSWORD).unwrap();
    audit_file(&path).unwrap();
}

#[test]
fn a_key_rotation_needs_the_new_owner_key_approved_first() {
    let path = tmp("council-rotate");
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Gosika's record").unwrap();
    let ids = council(&mut s, 2);
    let old_owner = s.owner_identity().public_key();
    refused(s.rotate_keys(PASSWORD));
    assert_eq!(s.owner_identity().public_key(), old_owner);
    let action = s.rotation_request().unwrap();
    assert!(action.starts_with("rotate|1|"));
    s.approve(approval(&path, &ids, &[0, 2], &action)).unwrap();
    // A refused try keeps the requested owner key, so the approval still fits after it.
    s.rotate_keys(PASSWORD).unwrap();
    let new_owner = hex::encode(s.owner_identity().public_key());
    assert!(action.ends_with(&new_owner));
    s.put(&s.owner_identity(), b"Pooja after the rotation")
        .unwrap();
    drop(s);
    let s = open(&path, PASSWORD).unwrap();
    assert_eq!(s.len(), 2);
    audit_file(&path).unwrap();
}

#[test]
fn a_bad_council_is_refused() {
    let path = tmp("council-shape");
    let mut s = open(&path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja").unwrap();
    let ids = members();
    let keys: Vec<Member> = ids.iter().map(Member::of).collect();
    assert!(s.set_council(keys.clone(), 0).is_err());
    assert!(s.set_council(keys.clone(), 4).is_err());
    assert!(
        s.set_council(vec![keys[0].clone(), keys[0].clone()], 1)
            .is_err()
    );
    assert!(s.set_council(Vec::new(), 1).is_err());
    assert!(s.council().is_none());
    let line = keys[1].line();
    assert_eq!(Member::parse(&line).unwrap(), keys[1]);
    assert!(Member::parse("pooja:gosika").is_err());
    // Without a council there is nothing to approve.
    let a = approval(&path, &ids, &[0], "grant|x");
    assert!(s.approve(a).is_err());
}
