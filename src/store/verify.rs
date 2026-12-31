//! Chain verification: every link, every signature, every signer trusted.

use std::sync::Arc;

use super::seal::{self, Seal};
use super::signers::{self, PqSigner, SignerKey};
use crate::chain::{GENESIS, Record};
use crate::encoding::{decode_hex, decode_hex_vec};
use crate::signing;
use crate::{Labels, VathiDbError};

/// Who may sign, with which post-quantum keys, and the seals that stand in for the
/// post-quantum signatures of batched records.
#[derive(Clone, Copy, Default)]
pub struct Trust<'a> {
    pub trusted: &'a [[u8; 32]],
    pub pq: &'a [PqSigner],
    pub slh: &'a [SignerKey],
    pub seals: &'a [Seal],
    /// Refuse records whose author had no ML-DSA key, so every record is post-quantum signed.
    pub require_pq: bool,
}

/// Verify all records of the database with salt `db`, in order.
pub fn verify_chain(
    records: &[Arc<Record>],
    labels: Labels,
    db: &[u8],
    trust: Trust<'_>,
) -> Result<(), VathiDbError> {
    verify_range(records, 0, records.len(), labels, db, trust)
}

/// `verify_chain` for the records from `from` up to `to`; earlier ones were checked before,
/// and only these need their signatures in memory.
pub fn verify_range(
    records: &[Arc<Record>],
    from: usize,
    to: usize,
    labels: Labels,
    db: &[u8],
    trust: Trust<'_>,
) -> Result<(), VathiDbError> {
    let keys = (trust.pq, trust.slh);
    let seals = seal::check(trust.seals, records, (from, to), labels, db, keys)?;
    super::time::check(&records[..to], from)?;
    let db = hex::encode(db);
    let mut prev = from.checked_sub(1).map_or(GENESIS, |i| records[i].hash());
    for (i, r) in records.iter().enumerate().take(to).skip(from) {
        verify_record(r, i as u64, &prev, labels, &db, trust.trusted)?;
        timed_has_pq_key(r, trust)?;
        let unsigned = r.pq_signature.is_none() && r.slh_signature.is_none();
        if !(unsigned && seal::covers(&seals, r, keys)) {
            verify_extra(r, trust)?;
        }
        prev = r.hash();
    }
    Ok(())
}

/// Check one new record, which must follow `prev`, before it is written. A `sealed` record's
/// post-quantum signatures come with the batch's seal instead.
pub fn verify_new(
    r: &Record,
    prev: &[u8; 32],
    labels: Labels,
    db: &[u8],
    trust: Trust<'_>,
    sealed: bool,
) -> Result<(), VathiDbError> {
    verify_record(r, r.id, prev, labels, &hex::encode(db), trust.trusted)?;
    timed_has_pq_key(r, trust)?;
    match sealed {
        true => Ok(()),
        false => verify_extra(r, trust),
    }
}

/// A record with a signed time was always written by a signer with an ML-DSA key, so one
/// without such a key had its post-quantum signer taken out.
fn timed_has_pq_key(r: &Record, trust: Trust<'_>) -> Result<(), VathiDbError> {
    let author = decode_hex::<32>(&r.author).ok_or(VathiDbError::BadSignature(r.id))?;
    match r.time.is_some() && signers::key_for(trust.pq, &author, r.id).is_none() {
        true => Err(VathiDbError::NotPostQuantum(r.id)),
        false => Ok(()),
    }
}

/// The ML-DSA and SLH-DSA signatures this record's author owed when it was written.
fn verify_extra<'a>(r: &Record, trust: Trust<'a>) -> Result<(), VathiDbError> {
    let (pq, slh) = (trust.pq, trust.slh);
    let author = decode_hex::<32>(&r.author).ok_or(VathiDbError::BadSignature(r.id))?;
    let key = |keys: &'a [SignerKey]| signers::key_for(keys, &author, r.id).map(|k| &k.key[..]);
    if trust.require_pq && key(pq).is_none() {
        return Err(VathiDbError::NotPostQuantum(r.id));
    }
    let ctx = r.context();
    let pq_check = |k: &[u8], m: &[u8], s: &[u8]| signing::pq::verify(k, m, s, &ctx);
    let slh_check = |k: &[u8], m: &[u8], s: &[u8]| signing::slh::verify(k, m, s, &ctx);
    let msg = r.signed_message();
    verify_with(r, &msg, key(pq), &r.pq_signature, pq_check)?;
    verify_with(r, &msg, key(slh), &r.slh_signature, slh_check)
}

fn verify_record(
    r: &Record,
    index: u64,
    prev: &[u8; 32],
    labels: Labels,
    db: &str,
    trusted: &[[u8; 32]],
) -> Result<(), VathiDbError> {
    if r.id != index || r.prev_hash != hex::encode(prev) {
        return Err(VathiDbError::BrokenChain(index));
    }
    // A record signed for another database can't be copied into this one.
    if r.db.as_deref().is_some_and(|d| d != db) || r.name() != labels.name() {
        return Err(VathiDbError::BrokenChain(index));
    }
    let pk = decode_hex::<32>(&r.author).ok_or(VathiDbError::BadSignature(index))?;
    if !trusted.contains(&pk) {
        return Err(VathiDbError::UntrustedSigner(r.author.clone()));
    }
    let sig = decode_hex::<64>(&r.signature).ok_or(VathiDbError::BadSignature(index))?;
    if !signing::verify(&pk, &r.signed_message(), &sig) {
        return Err(VathiDbError::BadSignature(index));
    }
    Ok(())
}

/// A signature is required exactly when the author had a key of that kind at this record.
fn verify_with(
    r: &Record,
    msg: &[u8],
    key: Option<&[u8]>,
    sig: &Option<String>,
    check: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> Result<(), VathiDbError> {
    let bad = VathiDbError::BadSignature(r.id);
    match (key, sig) {
        (None, None) => Ok(()),
        (Some(key), Some(sig)) => {
            let sig = decode_hex_vec(sig).ok_or(VathiDbError::BadSignature(r.id))?;
            check(key, msg, &sig).then_some(()).ok_or(bad)
        }
        _ => Err(bad),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::Identity;

    const DB: [u8; 16] = [3; 16];

    fn trust<'a>(trusted: &'a [[u8; 32]], pq: &'a [PqSigner]) -> Trust<'a> {
        Trust {
            trusted,
            pq,
            ..Trust::default()
        }
    }

    fn setup() -> (Identity, Vec<[u8; 32]>, Vec<PqSigner>) {
        let id = Identity::generate();
        let p = id.public();
        let pq = vec![PqSigner {
            ed25519: p.ed25519,
            key: p.ml_dsa,
            since: 0,
        }];
        (id, vec![p.ed25519], pq)
    }

    fn record(id: &Identity) -> Record {
        Record::new_signed(id, Labels::Current, &DB, 0, GENESIS, "00".into())
    }

    #[test]
    fn hybrid_signed_record_verifies() {
        let (id, trusted, pq) = setup();
        assert!(
            verify_chain(
                &[record(&id).into()],
                Labels::Current,
                &DB,
                trust(&trusted, &pq)
            )
            .is_ok()
        );
    }

    #[test]
    fn missing_ml_dsa_signature_is_rejected() {
        let (id, trusted, pq) = setup();
        let mut r = record(&id);
        r.pq_signature = None;
        assert!(matches!(
            verify_chain(&[r.into()], Labels::Current, &DB, trust(&trusted, &pq)),
            Err(VathiDbError::BadSignature(0))
        ));
    }

    #[test]
    fn changed_ml_dsa_signature_is_rejected() {
        let (id, trusted, pq) = setup();
        let mut r = record(&id);
        let mut sig = hex::decode(r.pq_signature.as_ref().unwrap()).unwrap();
        sig[100] ^= 1;
        r.pq_signature = Some(hex::encode(sig));
        assert!(matches!(
            verify_chain(&[r.into()], Labels::Current, &DB, trust(&trusted, &pq)),
            Err(VathiDbError::BadSignature(0))
        ));
    }

    #[test]
    fn ml_dsa_signature_from_another_key_is_rejected() {
        let (id, trusted, pq) = setup();
        let mut r = record(&id);
        r.pq_signature = record(&Identity::generate()).pq_signature;
        assert!(matches!(
            verify_chain(&[r.into()], Labels::Current, &DB, trust(&trusted, &pq)),
            Err(VathiDbError::BadSignature(0))
        ));
    }

    #[test]
    fn records_before_the_key_was_added_need_no_ml_dsa_signature() {
        let (id, trusted, mut pq) = setup();
        pq[0].since = 1;
        let mut r = record(&id);
        r.pq_signature = None;
        assert!(verify_chain(&[r.into()], Labels::Current, &DB, trust(&trusted, &pq)).is_ok());
    }

    #[test]
    fn ml_dsa_signature_without_a_registered_key_is_rejected() {
        let (id, trusted, _) = setup();
        assert!(matches!(
            verify_chain(
                &[record(&id).into()],
                Labels::Current,
                &DB,
                trust(&trusted, &[])
            ),
            Err(VathiDbError::BadSignature(0))
        ));
    }

    #[test]
    fn record_from_another_database_is_rejected() {
        let (id, trusted, pq) = setup();
        let other = Record::new_signed(&id, Labels::Current, &[4; 16], 0, GENESIS, "00".into());
        assert!(matches!(
            verify_chain(&[other.into()], Labels::Current, &DB, trust(&trusted, &pq)),
            Err(VathiDbError::BrokenChain(0))
        ));
    }

    #[test]
    fn removing_the_database_binding_breaks_the_signature() {
        let (id, trusted, pq) = setup();
        let mut r = record(&id);
        r.db = None;
        assert!(matches!(
            verify_chain(&[r.into()], Labels::Current, &DB, trust(&trusted, &pq)),
            Err(VathiDbError::BadSignature(0))
        ));
    }
}
