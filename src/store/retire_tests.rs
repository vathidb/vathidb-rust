use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::KdfParams;
use crate::signing::Identity;
use crate::store::storage::{RealDisk, Storage};

/// The real disk, except that writes fail while the flag is set.
#[derive(Clone, Default)]
struct Flaky(Arc<AtomicBool>);

impl Flaky {
    fn check(&self) -> io::Result<()> {
        match self.0.load(Ordering::SeqCst) {
            true => Err(io::Error::other("Pooja's disk is full")),
            false => Ok(()),
        }
    }
}

impl Storage for Flaky {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        RealDisk.read(p)
    }
    fn read_at(&self, p: &Path, o: u64, l: usize) -> io::Result<Vec<u8>> {
        RealDisk.read_at(p, o, l)
    }
    fn size(&self, p: &Path) -> io::Result<Option<u64>> {
        RealDisk.size(p)
    }
    fn write_at(&self, p: &Path, o: u64, b: &[u8]) -> io::Result<()> {
        self.check()?;
        RealDisk.write_at(p, o, b)
    }
    fn set_len(&self, p: &Path, l: u64) -> io::Result<()> {
        RealDisk.set_len(p, l)
    }
    fn sync_data(&self, p: &Path) -> io::Result<()> {
        RealDisk.sync_data(p)
    }
    fn create(&self, p: &Path, b: &[u8]) -> io::Result<()> {
        self.check()?;
        RealDisk.create(p, b)
    }
    fn sync_parent(&self, p: &Path) -> io::Result<()> {
        RealDisk.sync_parent(p)
    }
}

fn key(id: &Identity, since: u64) -> SignerKey {
    SignerKey {
        ed25519: id.public_key(),
        key: Vec::new(),
        since,
    }
}

#[test]
fn the_label_names_each_retired_signer_and_where_it_stops() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let want = format!(
        "{}:3,{}:5",
        hex::encode(a.public_key()),
        hex::encode(b.public_key())
    );
    assert_eq!(label(&[key(&a, 3), key(&b, 5)]), want);
    assert_eq!(label(&[]), "");
}

#[test]
fn only_records_from_the_retirement_on_are_refused() {
    let (pooja, other) = (Identity::generate(), Identity::generate());
    let r = |id: &Identity, n: u64| {
        Arc::new(Record::new_signed(
            id,
            crate::Labels::Current,
            &[3; 16],
            n,
            [0; 32],
            "00".into(),
        ))
    };
    let recs = [r(&pooja, 0), r(&other, 1), r(&pooja, 2)];
    let retired = [key(&pooja, 2)];
    assert!(check(&recs[..2], 0, &retired).is_ok());
    assert!(matches!(
        check(&recs, 0, &retired),
        Err(VathiDbError::RetiredSigner(_))
    ));
    assert!(check(&recs, 3, &retired).is_ok());
    assert!(check(&recs, 0, &[]).is_ok());
}

#[test]
fn only_a_trusted_signer_other_than_the_owner_is_retired_and_a_failed_write_keeps_none() {
    let path = std::env::temp_dir().join(format!("vathidb-retire-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let disk = Flaky::default();
    // A fresh password each run; the test never opens the file again.
    let password = hex::encode(crate::crypto::random_bytes::<24>());
    let mut s = Store::options()
        .kdf(KdfParams::MINIMUM)
        .storage(disk.clone())
        .open(&path, password.as_bytes())
        .unwrap();
    let (gosika, stranger) = (Identity::generate(), Identity::generate());
    assert!(matches!(
        s.retire_signer(&stranger.public_key()),
        Err(VathiDbError::UntrustedSigner(_))
    ));
    let owner = s.owner_identity().public_key();
    assert!(matches!(
        s.retire_signer(&owner),
        Err(VathiDbError::OwnerCannotRetire)
    ));
    s.trust(&gosika.public()).unwrap();
    disk.0.store(true, Ordering::SeqCst);
    assert!(s.retire_signer(&gosika.public_key()).is_err());
    assert!(
        !s.is_retired(&gosika.public_key()),
        "a failed write retires no one"
    );
    disk.0.store(false, Ordering::SeqCst);
    s.retire_signer(&gosika.public_key()).unwrap();
    assert!(s.is_retired(&gosika.public_key()) && !s.is_retired(&owner));
    s.retire_signer(&gosika.public_key()).unwrap();
    assert_eq!(s.retired.len(), 1);
    let _ = std::fs::remove_file(&path);
}
