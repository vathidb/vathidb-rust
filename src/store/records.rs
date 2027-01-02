//! Writing and reading one record: padding, two layers of encryption, signatures.

use std::sync::Arc;

use super::entry::Entry;
use super::{Store, signers, verify};
use crate::VathiDbError;
use crate::chain::{Body, Record};
use crate::crypto::{self, compress};
use crate::signing::Identity;

impl Store {
    /// Encrypt, sign, chain and save a record without checking its contents.
    pub(super) fn append(&mut self, author: &Identity, data: &[u8]) -> Result<u64, VathiDbError> {
        let op = crate::docs::op::DocOp::decode(data);
        self.may_write(author, op.as_ref().map(|o| o.collection))?;
        self.start_epoch_before_write()?;
        let (saved_pq, saved_len, saved_disk) = (self.pq.len(), self.records.len(), self.disk);
        let id = self.append_record(author, data).inspect_err(|_| {
            // Undo only if nothing reached the disk, so memory always matches the file.
            if self.disk == saved_disk {
                self.pq.truncate(saved_pq);
                self.records.truncate(saved_len);
            }
        })?;
        self.searched_own_record(saved_len, data, &author.public_key());
        // This store's own record leaves the keyring file as it was, so its decrypted copy stays valid; a mark may not.
        let mut cache = self.keyring_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(((_, _, seen), _)) = cache.as_mut()
            && *seen == saved_len
            && !data.starts_with(super::keyring::MARK)
        {
            *seen = self.records.len();
        }
        Ok(id)
    }

    /// Whether `author` may write a record now, to `collection` if it is a document change.
    pub(super) fn may_write(
        &self,
        author: &Identity,
        collection: Option<&str>,
    ) -> Result<(), VathiDbError> {
        let author_key = author.public_key();
        if !self.is_trusted(&author_key) {
            return Err(VathiDbError::UntrustedSigner(hex::encode(author_key)));
        }
        if self.is_retired(&author_key) {
            return Err(VathiDbError::RetiredSigner(hex::encode(author_key)));
        }
        self.check_grant(&author_key, self.len() as u64, collection)?;
        self.check_level(author)
    }

    fn append_record(&mut self, author: &Identity, data: &[u8]) -> Result<u64, VathiDbError> {
        let mut change = Vec::new();
        // A trusted signer from before hybrid signing gets its ML-DSA key in the same commit.
        let public = author.public();
        match signers::newest(&self.pq, &public.ed25519) {
            None => change.push(self.add_pq_key(&public)),
            Some(k) if k.key != public.ml_dsa => {
                return Err(VathiDbError::InvalidKey(format!(
                    "signer {} has a different ML-DSA key than the one registered here; a signer \
                     at a new level needs upgrade_signer",
                    hex::encode(public.ed25519)
                )));
            }
            Some(_) => {}
        }
        let id = self.len() as u64;
        let prev = self.head();
        let labels = self.keys.labels;
        let aad = Record::aad(labels.name(), &self.salt, id);
        // Each record has its own key, so random nonces can never collide under one key.
        let key = self.keys.record_key(&aad)?;
        let compressed = self
            .compress
            .then(|| compress::compress(data))
            .transpose()?;
        let (data, prefix) = match &compressed {
            Some(c) => (&c[..], compress::PREFIX),
            None => (data, ""),
        };
        // Padding hides the exact size of the data; padding and both layers share one buffer.
        let sealed = crypto::encrypt_padded(self.is_fips(), &key, data, &aad)?;
        drop(compressed);
        let body = Body {
            ciphertext: hex::encode(sealed),
            cipher: format!("{prefix}{}", crypto::cipher_label(self.is_fips())),
            time: Some(self.next_time()?),
        };
        // Inside a batch the seal at its end carries the post-quantum signatures.
        let sealed = self.pending.is_some() && !self.strict_signing;
        let mut record = Record::new_ed25519(author, labels, &self.salt, id, prev, body);
        if !sealed {
            record = record.with_pq(author);
        }
        if !sealed && signers::has_key(&self.slh, &author.public_key()) {
            let sig = author.sign_slh(&record.signed_message(), &record.context());
            record.slh_signature = Some(hex::encode(sig));
        }
        // A faulty signature would make the database unreadable and can leak the signing key.
        verify::verify_new(&record, &prev, labels, &self.salt, self.signers(), sealed)?;
        // The store and the pending change share one copy of a possibly large record.
        let record = Arc::new(record);
        self.records.push(Arc::clone(&record));
        change.push(Entry::Record(record));
        self.write_change(change)?;
        Ok(id)
    }
}
