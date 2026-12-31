//! Who can do what: only the password changes who opens the database, and refused writes leave nothing.

mod common;

use std::fs;

use common::{PASSWORD, open, tmp, two_records};
use vathidb::crypto::MemberKey;
use vathidb::signing::Identity;
use vathidb::workers::{Backup, Worker, backups};
use vathidb::{Store, VathiDbError};

const NEW_PASSWORD: &[u8] = b"Gosika-took-over-this-db-77";

fn as_member(path: &std::path::Path, key: &MemberKey) -> Result<Store, VathiDbError> {
    Store::options().open_with_member_key(path, key)
}

/// THREAT_MODEL.md: "only the owner's password adds or removes members".
#[test]
fn a_member_cannot_change_the_password() {
    let gosika = MemberKey::generate();
    let path = two_records("oog-member-passwd");
    open(&path, PASSWORD)
        .unwrap()
        .add_member(&gosika.public())
        .unwrap();
    let mut m = as_member(&path, &gosika).unwrap();
    let r = m.change_password(NEW_PASSWORD);
    drop(m);
    let owner = open(&path, PASSWORD);
    assert!(
        r.is_err() && owner.is_ok(),
        "member change_password = {:?}; owner's own password now: {:?}",
        r.err(),
        owner.err()
    );
}

#[test]
fn a_member_cannot_add_or_remove_members() {
    let gosika = MemberKey::generate();
    let path = two_records("oog-member-members");
    open(&path, PASSWORD)
        .unwrap()
        .add_member(&gosika.public())
        .unwrap();
    let mut m = as_member(&path, &gosika).unwrap();
    let added = m.add_member(&MemberKey::generate().public());
    let removed = m.remove_members();
    assert!(
        added.is_err() && removed.is_err(),
        "member add_member = {added:?}, remove_members = {removed:?}"
    );
}

/// A put_for that is refused should leave nothing behind.
#[test]
fn a_refused_put_for_writes_no_subject_key_or_mark() {
    let path = tmp("oog-putfor-grant");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.grant(&pooja.public_key(), &["orders"]).unwrap();
    let before = s.len();
    let r = s.put_for("Pooja Gosika", &pooja, b"Pooja's address");
    assert!(matches!(r, Err(VathiDbError::NotPermitted(_))), "{r:?}");
    let stranger = Identity::generate();
    let r2 = s.put_for("gosika", &stranger, b"gosika's address");
    assert!(
        matches!(r2, Err(VathiDbError::UntrustedSigner(_))),
        "{r2:?}"
    );
    assert_eq!(
        (
            s.len(),
            s.has_subject("Pooja Gosika").unwrap(),
            s.has_subject("gosika").unwrap()
        ),
        (before, false, false),
        "refused put_for calls left records and subject keys behind"
    );
}

/// #101 was fixed for trust; upgrade_signer and add_slh_key still report success.
#[test]
fn upgrading_a_retired_signer_is_refused() {
    let path = tmp("oog-retired-upgrade");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = Identity::generate();
    s.trust(&pooja.public()).unwrap();
    s.retire_signer(&pooja.public_key()).unwrap();
    let slh = s.add_slh_key(&pooja.public_key(), &pooja.slh_public_key());
    let up = s.upgrade_signer(&pooja.at_level(vathidb::signing::Level::High));
    assert!(
        slh.is_err() && up.is_err(),
        "retired signer: add_slh_key = {slh:?}, upgrade_signer = {up:?}"
    );
}

/// The clerk refuses a copy with fewer retirements; a copy with a grant taken away passes and
/// the backup holding the grant is pruned.
#[test]
fn the_backup_clerk_refuses_a_copy_without_the_grant() {
    let path = two_records("oog-clerk-grant");
    let dir = tmp("oog-clerk-grant-backups");
    let pooja = Identity::generate();
    open(&path, PASSWORD)
        .unwrap()
        .trust(&pooja.public())
        .unwrap();
    let before = fs::read(&path).unwrap();
    open(&path, PASSWORD)
        .unwrap()
        .grant(&pooja.public_key(), &["orders"])
        .unwrap();
    Backup::new(&path, &dir).keep(1).run().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    fs::write(&path, &before).unwrap();
    let report = Backup::new(&path, &dir).keep(1).run();
    let left = backups(&dir).unwrap();
    let limited = open(left.last().unwrap(), PASSWORD)
        .unwrap()
        .allowed_collections(&pooja.public_key(), 99)
        .is_some();
    assert!(
        report.is_err() || limited,
        "clerk said {report:?}; {} backup(s) left, none holds the grant",
        left.len()
    );
}

/// Trusting a signer and adding or removing members are logged like other admin actions.
#[test]
fn trust_and_members_reach_the_access_log() {
    let path = two_records("oog-audit-admin");
    let log = tmp("oog-audit-admin-log");
    let mut s = open(&path, PASSWORD).unwrap();
    let mut a = s.audited(&log).unwrap();
    let pooja = Identity::generate();
    a.trust(&pooja.public()).unwrap();
    a.add_member(&MemberKey::generate().public()).unwrap();
    a.remove_members().unwrap();
    let (lines, _) = a.read_log(&log).unwrap();
    let actions: Vec<String> = lines.iter().map(|(e, _)| e.action.clone()).collect();
    assert_eq!(actions, ["open", "trust", "add_member", "remove_members"]);
}

/// A member silently replaces the owner's recovery key, then rotates the keys with a password
/// of its own: the owner has no way back in.
#[test]
fn a_member_cannot_replace_the_recovery_key_or_rotate() {
    let gosika = MemberKey::generate();
    let path = two_records("oog-member-takeover");
    let mut s = open(&path, PASSWORD).unwrap();
    let owners_key = s.add_recovery_key().unwrap();
    s.add_member(&gosika.public()).unwrap();
    drop(s);
    let mut m = as_member(&path, &gosika).unwrap();
    let replaced = m.add_recovery_key();
    let passwd = m.change_password(NEW_PASSWORD);
    let rotated = m.rotate_keys(NEW_PASSWORD);
    drop(m);
    let by_recovery = Store::options().open_with_recovery_key(&path, &owners_key);
    assert!(
        by_recovery.is_ok(),
        "member: add_recovery_key ok={}, change_password ok={}, rotate_keys ok={}; owner's \
         recovery key now: {:?}; owner's password: {:?}",
        replaced.is_ok(),
        passwd.is_ok(),
        rotated.is_ok(),
        by_recovery.err(),
        open(&path, PASSWORD).err()
    );
}
