//! `VATHIDB_WITNESS`: one or more rollback witnesses, with their cosigning keys pinned on first use;
//! `VATHIDB_TRUST`: a trust policy file that names the witnesses and their keys ahead of time.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use vathidb::Anchor;
use vathidb::store::Storage;
use vathidb::witness::{
    Book, QuorumAnchor, TrustPolicy, Witness, WitnessAnchor, decode_key, encode_key, fetch_key,
};

use crate::{CliError, state};

/// The anchor the environment asks for: a trust policy, a witness list, or neither.
pub fn from_env() -> Result<Option<Box<dyn Anchor>>, CliError> {
    // A setting that is there but not text is an error, never the same as no setting.
    let trust = env::var_os("VATHIDB_TRUST");
    let list = match env::var("VATHIDB_WITNESS") {
        Ok(list) => Some(list),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(CliError::Usage("VATHIDB_WITNESS is not valid text".into()));
        }
    };
    if list.is_none() && env::var_os("VATHIDB_WITNESS_QUORUM").is_some() {
        return Err(CliError::Usage(
            "VATHIDB_WITNESS_QUORUM needs a witness list in VATHIDB_WITNESS".into(),
        ));
    }
    if list.as_deref().is_some_and(|l| l.trim().is_empty()) {
        return Err(CliError::Usage("VATHIDB_WITNESS is empty".into()));
    }
    match (trust, list) {
        (Some(_), Some(_)) => Err(CliError::Usage(
            "set VATHIDB_TRUST or VATHIDB_WITNESS, not both".into(),
        )),
        (Some(path), None) => {
            let shown = path.to_string_lossy();
            let text = fs::read_to_string(&path).map_err(|e| {
                CliError::Failed(format!("could not read trust policy {shown}: {e}"))
            })?;
            Ok(Some(TrustPolicy::parse(&text)?.anchor()?))
        }
        (None, Some(list)) => anchor(&list).map(Some),
        (None, None) => Ok(None),
    }
}

/// The trust policy line for the witness keeping anchors in `dir`, to copy to its clients.
pub fn key_line(dir: &str) -> Result<String, CliError> {
    Ok(format!(
        "witness <address> {}",
        encode_key(&existing(dir)?.key())
    ))
}

/// The witness in `dir`, which must already have its key: these commands print a key for
/// clients to trust, so they never make a new one.
fn existing(dir: &str) -> Result<Book, CliError> {
    if !std::path::Path::new(dir).join("witness.key").is_file() {
        return Err(CliError::Failed(format!(
            "no witness key in {dir}; start the witness there once with `vathidb witness`"
        )));
    }
    Ok(Book::new(dir)?)
}

/// Check a public log folder against a database's verifier keys, oldest first.
pub fn check_log(dir: &str, vkeys: &[String]) -> Result<String, CliError> {
    let vkeys: Vec<&str> = vkeys.iter().map(String::as_str).collect();
    let head = vathidb::witness::public_log::check(std::path::Path::new(dir), &vkeys)?;
    Ok(format!("ok: {} records under {}", head.count, head.origin))
}

/// The witness's verifier key for standard checkpoint tooling (C2SP signed-note).
pub fn vkey_line(dir: &str) -> Result<String, CliError> {
    Ok(vathidb::witness::witness_vkey(
        &existing(dir)?.key().ed25519,
    ))
}

/// The anchor for a comma-separated list of witness addresses; `VATHIDB_WITNESS_QUORUM` sets how
/// many must answer (a majority by default).
fn anchor(list: &str) -> Result<Box<dyn Anchor>, CliError> {
    let addresses: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .collect();
    let need = match env::var("VATHIDB_WITNESS_QUORUM") {
        Ok(n) => n
            .parse()
            .map_err(|_| CliError::Usage(format!("VATHIDB_WITNESS_QUORUM is not a number: {n}")))?,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(CliError::Usage(
                "VATHIDB_WITNESS_QUORUM is not a number".into(),
            ));
        }
        Err(env::VarError::NotPresent) => addresses.len() / 2 + 1,
    };
    let twice = |i: usize, a: &&str| addresses[..i].contains(a);
    if addresses.iter().enumerate().any(|(i, a)| twice(i, a)) {
        return Err(CliError::Usage(
            "VATHIDB_WITNESS lists a witness twice".into(),
        ));
    }
    if let ([one], 1) = (&addresses[..], need) {
        let key = pinned_key(one)?;
        return Ok(Box::new(WitnessAnchor::pinned(one, key)));
    }
    // A witness that can't be reached for its key counts as a failed answer, so the quorum decides.
    let keys: Vec<_> = addresses.iter().map(|a| pinned_key(a)).collect();
    let pins: Vec<String> = keys.iter().flatten().map(encode_key).collect();
    if pins.iter().enumerate().any(|(i, k)| pins[..i].contains(k)) {
        return Err(CliError::Usage(
            "VATHIDB_WITNESS names one witness under two addresses".into(),
        ));
    }
    let witnesses = addresses
        .iter()
        .zip(keys)
        .map(|(a, key)| -> Witness {
            match key {
                Ok(key) => Box::new(WitnessAnchor::pinned(a, key)),
                Err(CliError::Usage(m) | CliError::Failed(m)) => Box::new(Down(m)),
            }
        })
        .collect();
    Ok(Box::new(QuorumAnchor::new(witnesses, need)?))
}

/// The key of the witness at `address`, pinned in the state folder: fetched the first time,
/// checked after.
fn pinned_key(address: &str) -> Result<vathidb::signing::PublicSigner, CliError> {
    let path = key_dir()?.join(address.replace([':', '/', '\\'], "_"));
    let damaged =
        |why: String| CliError::Failed(format!("witness key pin {}: {why}", path.display()));
    let read = |saved: Vec<u8>| {
        std::str::from_utf8(saved.trim_ascii())
            .map_err(|_| damaged("not a witness key".into()))
            .and_then(|text| decode_key(text).map_err(|e| damaged(e.to_string())))
    };
    // Only a missing pin is fetched; a damaged one is never replaced by whoever answers.
    match fs::read(&path) {
        Ok(saved) => read(saved),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = fetch_key(address)
                .map_err(|e| CliError::Failed(format!("witness {address}: {e}")))?;
            match pin(&path, encode_key(&key).as_bytes()) {
                Ok(()) => Ok(key),
                // Another command pinned it first: its key is the one kept.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    read(fs::read(&path).map_err(|e| damaged(e.to_string()))?)
                }
                Err(e) => Err(damaged(format!("could not save it: {e}"))),
            }
        }
        Err(e) => Err(damaged(e.to_string())),
    }
}

/// Save a pin whole, under a temporary name of this process's own, then link it into place:
/// the link fails if another command already pinned the key, so the first pin wins.
fn pin(path: &Path, text: &[u8]) -> std::io::Result<()> {
    fs::create_dir_all(path.parent().unwrap_or(Path::new(".")))?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    vathidb::store::RealDisk.create(&tmp, text)?;
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    linked
}

/// A witness that could not be reached for its key: every answer from it is a failure.
struct Down(String);

impl Anchor for Down {
    fn load(&self, _: &[u8]) -> Result<Option<String>, vathidb::VathiDbError> {
        Err(vathidb::VathiDbError::Witness(self.0.clone()))
    }
    fn save(&self, _: &[u8], _: &str) -> Result<(), vathidb::VathiDbError> {
        Err(vathidb::VathiDbError::Witness(self.0.clone()))
    }
}

fn key_dir() -> Result<PathBuf, CliError> {
    let anchors = state::anchor_dir().ok_or_else(|| {
        CliError::Failed(
            "no home folder for witness keys; set VATHIDB_STATE_DIR to an absolute path".into(),
        )
    })?;
    Ok(anchors.with_file_name("witness-keys"))
}

/// A witness, with this machine's own anchor folder behind it: a witness that holds nothing yet
/// for a database is not trusted over an anchor this machine already has, and the local anchor
/// keeps up, so leaving the witness later loses nothing.
pub struct WithLocal {
    pub witness: Box<dyn Anchor>,
    pub local: vathidb::FileAnchor,
}

impl Anchor for WithLocal {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, vathidb::VathiDbError> {
        self.load_valid(salt, &|_| true)
    }
    fn load_valid(
        &self,
        salt: &[u8],
        valid: vathidb::store::Valid<'_>,
    ) -> Result<Option<String>, vathidb::VathiDbError> {
        let local = self.local.load_valid(salt, valid);
        match (self.witness.load_valid(salt, valid)?, local) {
            (None, local) => local,
            // An anchor from keys this copy can't follow means an older copy: this machine's anchor could be restored with it.
            (Some(r), _) if !valid(&r) => Err(vathidb::VathiDbError::Witness(
                "the witness holds an anchor this database's keys don't vouch for: an older copy, or another database".into(),
            )),
            (Some(r), Ok(Some(l))) if progress(&l) > progress(&r) => {
                eprintln!(
                    "warning: the witness is behind this machine's anchor; checking against this machine's"
                );
                Ok(Some(l))
            }
            (remote, _) => Ok(remote),
        }
    }
    fn save(&self, salt: &[u8], data: &str) -> Result<(), vathidb::VathiDbError> {
        self.witness.save(salt, data)?;
        self.keep_local(salt, data);
        Ok(())
    }
    fn save_proven(
        &self,
        salt: &[u8],
        data: &str,
        prove: vathidb::store::Prove<'_>,
    ) -> Result<(), vathidb::VathiDbError> {
        self.witness.save_proven(salt, data, prove)?;
        self.keep_local(salt, data);
        Ok(())
    }
}

impl WithLocal {
    /// Move this machine's anchor forward to `data`, never back.
    fn keep_local(&self, salt: &[u8], data: &str) {
        let old = self.local.load(salt).ok().flatten();
        if old.is_none_or(|o| progress(&o) <= progress(data)) {
            let _ = self.local.save(salt, data);
        }
    }
}

/// How far an anchor has got: its record count, then its signer key, retirement and grant
/// counts, each of which only grows.
fn progress(anchor: &str) -> (u64, u64) {
    let v: serde_json::Value = serde_json::from_str(anchor).unwrap_or_default();
    let n = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
    let settings = v["settings"]
        .as_object()
        .map_or(0, |s| s.values().map(n).sum());
    (n(&v["count"]), settings)
}

/// The rollback anchor for this command: the witnesses in `VATHIDB_WITNESS`, backed by this
/// machine's anchor folder when there is one, else that folder alone.
pub fn chosen(is_new: bool) -> Result<Box<dyn Anchor>, CliError> {
    let local = match crate::state::anchor_dir() {
        Some(dir) => {
            if is_new {
                let what = format!("the anchor folder {}", dir.display());
                crate::state::prepare(&dir)
                    .map_err(|e| CliError::Failed(format!("could not use {what}: {e}")))?;
            }
            Some(vathidb::FileAnchor::new(dir))
        }
        None => None,
    };
    match (from_env()?, local) {
        (Some(witness), Some(local)) => Ok(Box::new(WithLocal { witness, local })),
        (Some(witness), None) => Ok(witness),
        (None, Some(local)) => Ok(Box::new(local)),
        (None, None) => Err(CliError::Failed(
            "no home folder for rollback anchors; set VATHIDB_STATE_DIR to an absolute path".into(),
        )),
    }
}
