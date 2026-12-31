//! Member keys: another person's own way in, through ML-KEM-1024.

use std::path::Path;

use vathidb::crypto::{MemberKey, MemberPublicKey};

use crate::CliError;

/// `vathidb member-key <file>`: make a member key, keep it in `file`, print its public half.
pub fn new_key(file: &str) -> Result<String, CliError> {
    let key = MemberKey::generate();
    key.save(file)
        .map_err(|e| CliError::Failed(format!("could not write {file}: {e}")))?;
    Ok(format!(
        "member key saved to {file}; keep it private. Give the owner this public key:\n{}",
        key.public().to_text()
    ))
}

/// A member's public key, given as its text or as a file holding it.
pub fn public_key(arg: &str) -> Result<MemberPublicKey, CliError> {
    let text = match Path::new(arg).is_file() {
        true => std::fs::read_to_string(arg)
            .map_err(|e| CliError::Failed(format!("could not read {arg}: {e}")))?,
        false => arg.to_owned(),
    };
    // The file from `member-key` output may hold the message line too: use the key line.
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("vathidb-member-pub-"))
        .unwrap_or(&text);
    Ok(MemberPublicKey::parse(line)?)
}

/// Read the member key in `path`.
pub fn load(path: &str) -> Result<MemberKey, CliError> {
    MemberKey::load(path).map_err(|e| CliError::Failed(format!("member key {path}: {e}")))
}
