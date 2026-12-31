//! Retired signers, SLH-DSA key levels, backups with no key slots, and what the key keeper and
//! tamper drill report.

mod common;

use common::log::edit_entries;
use common::{PASSWORD, tmp, two_records};
use vathidb::signing::{Identity, Level};
use vathidb::store::audit_file;
use vathidb::workers::{KeyKeeper, SignerWatch, TamperDrill, Worker};
use vathidb::{KdfParams, VathiDbError};

#[test]
fn a_retired_signer_can_not_be_trusted_again_and_may_leave_the_allow_list() {
    let path = two_records("pooja-retire-again");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let gosika = Identity::generate();
    s.trust(&gosika.public()).unwrap();
    s.retire_signer(&gosika.public_key()).unwrap();
    let again = s.trust(&gosika.public());
    assert!(
        matches!(again, Err(VathiDbError::RetiredSigner(_))),
        "{again:?}"
    );
    let owner = s.owner_identity().public_key();
    drop(s);
    let audit = audit_file(&path).unwrap();
    let retired: Vec<bool> = audit.signers.iter().map(|s| s.retired).collect();
    assert_eq!(retired, [false, true]);
    let mut watch = SignerWatch::new(&path).allow(vec![owner]);
    assert!(watch.run().is_ok());
}

#[test]
fn an_slh_dsa_key_at_another_level_than_the_signer_is_refused() {
    let path = two_records("pooja-slh-level");
    let mut s = common::open(&path, PASSWORD).unwrap();
    let gosika = Identity::generate().at_level(Level::High);
    s.trust(&gosika.public()).unwrap();
    let standard = Identity::generate().slh_public_key();
    let wrong = s.add_slh_key(&gosika.public_key(), &standard);
    assert!(
        matches!(wrong, Err(VathiDbError::InvalidKey(_))),
        "{wrong:?}"
    );
    s.add_slh_key(&gosika.public_key(), &gosika.slh_public_key())
        .unwrap();
    s.put(&gosika, b"from Gosika").unwrap();
}

#[test]
fn a_backup_with_no_key_slots_fails_the_keyless_check() {
    let path = two_records("pooja-no-slots");
    edit_entries(&path, |e| e.retain(|x| x["type"] != "key_slot"));
    assert!(audit_file(&path).is_err());
    assert!(common::open(&path, PASSWORD).is_err());
}

#[test]
fn the_key_keeper_names_changed_slots_beside_other_problems() {
    let path = two_records("pooja-keys-changed");
    let memory = tmp("pooja-keys-changed.memory");
    let _ = std::fs::remove_file(&memory);
    let keeper = || {
        KeyKeeper::new(&path)
            .min_kdf(KdfParams::MINIMUM)
            .remember(&memory)
    };
    let first = keeper().run().unwrap_err().to_string();
    assert!(
        first.contains("no recovery key") && !first.contains("changed"),
        "{first}"
    );
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.change_password(b"Pooja-new-Orbit-77-lunar").unwrap();
    drop(s);
    let second = keeper().run().unwrap_err().to_string();
    assert!(second.contains("key slots changed"), "{second}");
}

#[test]
fn the_tamper_drill_counts_changes_only_a_full_open_catches() {
    let path = two_records("pooja-drill-third");
    let said = TamperDrill::new(&path).rounds(200).run().unwrap();
    assert!(
        said.contains("changed only what a full open checks"),
        "{said}"
    );
}
