//! SHA-256 hash chain: each record commits to the previous one.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Labels;
use crate::signing::Identity;

/// The `prev_hash` of the first record.
pub const GENESIS: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, Serialize, Deserialize)]
/// One encrypted, signed entry in the chain.
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Position in the chain, starting at 0.
    pub id: u64,
    /// Hex hash of the previous record.
    pub prev_hash: String,
    /// Hex `nonce || AES-GCM ciphertext+tag`.
    pub ciphertext: String,
    /// Hex Ed25519 public key of the writer.
    pub author: String,
    /// Hex Ed25519 signature over `signed_message`.
    pub signature: String,
    /// Hex ML-DSA signature over `signed_message`; absent on records written before hybrid signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
    /// Hex SLH-DSA signature over `signed_message`, for signers with an SLH-DSA key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slh_signature: Option<String>,
    /// Hex salt of the database the record belongs to; its signatures and encryption are bound to
    /// this database and to the record's position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
    /// The format name the record is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<String>,
    /// Encryption label; absent means AES-256-GCM alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// When the author wrote it, in milliseconds since 1970 UTC, covered by its signatures;
    /// absent on records from before signed times.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<u64>,
    /// The record's hash, kept once its signatures were checked and dropped from memory.
    #[serde(skip)]
    pub kept_hash: Option<[u8; 32]>,
    /// Where the record's entry starts in the log file and its length, once written.
    #[serde(skip)]
    pub kept_at: Option<(u64, u32)>,
}

/// What a new record holds besides its place in the chain.
pub struct Body {
    /// Hex ciphertext.
    pub ciphertext: String,
    /// Cipher label, such as `crypto::LAYERED_SIV`.
    pub cipher: String,
    /// When it was written, in milliseconds since 1970 UTC.
    pub time: Option<u64>,
}

impl Record {
    /// Build a record for the database with salt `db` and sign it with both of `author`'s keys.
    pub fn new_signed(
        author: &Identity,
        labels: Labels,
        db: &[u8],
        id: u64,
        prev: [u8; 32],
        ciphertext: String,
    ) -> Self {
        let body = Body {
            ciphertext,
            cipher: crate::crypto::LAYERED_SIV.into(),
            time: None,
        };
        Self::new_ed25519(author, labels, db, id, prev, body).with_pq(author)
    }

    /// Add `author`'s ML-DSA signature.
    pub fn with_pq(mut self, author: &Identity) -> Self {
        let msg = self.signed_message();
        self.pq_signature = Some(hex::encode(author.sign_pq(&msg, &self.context())));
        self
    }

    /// Like `new_signed`, but only the Ed25519 signature; a batch seal adds the rest.
    pub fn new_ed25519(
        author: &Identity,
        labels: Labels,
        db: &[u8],
        id: u64,
        prev: [u8; 32],
        body: Body,
    ) -> Self {
        let mut record = Record {
            id,
            prev_hash: hex::encode(prev),
            ciphertext: body.ciphertext,
            author: hex::encode(author.public_key()),
            signature: String::new(),
            pq_signature: None,
            slh_signature: None,
            db: Some(hex::encode(db)),
            labels: labels.tag(),
            cipher: Some(body.cipher),
            time: body.time,
            kept_hash: None,
            kept_at: None,
        };
        record.signature = hex::encode(author.sign(&record.signed_message()));
        record
    }

    /// The exact bytes that get signed. Older records keep their original layout so their
    /// signatures still verify.
    pub fn signed_message(&self) -> Vec<u8> {
        let (id, prev, ct, author) = (self.id, &self.prev_hash, &self.ciphertext, &self.author);
        let domain = format!("{} record v2", self.name());
        let time = self.time.map(|t| format!("|time={t}")).unwrap_or_default();
        let head = match (&self.db, &self.cipher) {
            (Some(db), Some(c)) => format!("{domain}|db={db}|cipher={c}{time}|{id}|{prev}|"),
            (Some(db), None) => format!("{domain}|db={db}|{id}|{prev}|"),
            (None, _) => format!("{id}|{prev}|"),
        };
        // Sized once: a large ciphertext would otherwise be copied as the text grows.
        let mut out = Vec::with_capacity(head.len() + ct.len() + 1 + author.len());
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(ct.as_bytes());
        out.push(b'|');
        out.extend_from_slice(author.as_bytes());
        out
    }

    /// Associated data for the record's AES-GCM encryption: its ciphertext only decrypts as
    /// record `id` of the database with salt `db`, so it can't be moved to another place.
    pub fn aad(name: &str, db: &[u8], id: u64) -> Vec<u8> {
        format!("{name} record v2|db={}|id={id}", hex::encode(db)).into_bytes()
    }

    /// The format name this record is bound to.
    pub fn name(&self) -> &str {
        self.labels.as_deref().unwrap_or(Labels::Current.name())
    }

    /// Context string for this record's post-quantum signatures.
    pub fn context(&self) -> Vec<u8> {
        format!("{} record v1", self.name()).into_bytes()
    }

    /// Hash of the whole record, signature included; the next record links to it.
    pub fn hash(&self) -> [u8; 32] {
        if let Some(h) = self.kept_hash {
            return h;
        }
        let mut h = Sha256::new();
        h.update(self.signed_message());
        h.update(self.signature.as_bytes());
        if let Some(pq) = &self.pq_signature {
            h.update(b"|pq|");
            h.update(pq.as_bytes());
        }
        if let Some(slh) = &self.slh_signature {
            h.update(b"|slh|");
            h.update(slh.as_bytes());
        }
        h.finalize().into()
    }

    /// For a record in the file: keep the hash and place, and drop the rest, which is read back
    /// from the file when needed.
    pub fn make_lean(&mut self) {
        if self.kept_at.is_none() {
            return;
        }
        self.kept_hash = Some(self.hash());
        (self.signature, self.prev_hash) = (String::new(), String::new());
        (self.pq_signature, self.slh_signature) = (None, None);
        self.ciphertext = String::new();
    }
}
