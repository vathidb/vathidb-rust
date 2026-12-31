//! Each key rotation under a council needs its own approval, also two rotations with no record between them.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::VathiDbError;
use vathidb::signing::Identity;
use vathidb::store::{Approval, Member, Store, council_sign, database_salt};

/// A store with one record and a council of 3 needing 2, and a way to approve an action with `who`.
fn with_council(path: &std::path::Path) -> (Store, impl Fn(&str, [u32; 2]) -> Approval) {
    let mut s = open(path, PASSWORD).unwrap();
    s.put(&s.owner_identity(), b"Pooja Gosika").unwrap();
    let ids: Vec<Identity> = (1..=3u8).map(|i| Identity::from_bytes(&[i; 32])).collect();
    s.set_council(ids.iter().map(Member::of).collect(), 2)
        .unwrap();
    let salt = database_salt(path).unwrap();
    let approve = move |action: &str, who: [u32; 2]| Approval {
        action: action.to_owned(),
        signatures: who
            .iter()
            .map(|&i| council_sign(&ids[i as usize], i, &salt, action))
            .collect(),
    };
    (s, approve)
}

#[test]
fn a_second_rotation_needs_its_own_rotate_approval() {
    let path = tmp("council-two-rotations");
    let (mut s, approve) = with_council(&path);
    let first = s.rotation_request().unwrap();
    s.approve(approve(&first, [0, 1])).unwrap();
    s.rotate_keys(PASSWORD).unwrap();
    let refused = s.rotate_keys(PASSWORD);
    let Err(VathiDbError::ApprovalNeeded(named)) = refused else {
        panic!("{refused:?}")
    };
    assert!(named.starts_with("rotate|"), "the refusal names {named}");
}

#[test]
fn two_rotations_in_a_row_each_with_their_own_approval_go_through() {
    let path = tmp("council-two-rotations-ok");
    let (mut s, approve) = with_council(&path);
    for _ in 0..2 {
        let request = s.rotation_request().unwrap();
        s.approve(approve(&request, [0, 2])).unwrap();
        s.rotate_keys(PASSWORD).unwrap();
    }
    drop(s);
    assert!(open(&path, PASSWORD).is_ok());
    assert!(vathidb::store::audit_file(&path).is_ok());
    let out = std::process::Command::new("python3")
        .args(["tools/verify/vathidb_verify.py".as_ref(), path.as_os_str()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
