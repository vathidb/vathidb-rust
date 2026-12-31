//! `signer-check`: run the signer watcher once, no password needed.

use vathidb::encoding::decode_hex;
use vathidb::workers::{SignerWatch, Worker};

use crate::CliError;

/// `signer-check <file> [--allow <keys file> | --list]`: report signer problems; the keys file
/// holds one hex Ed25519 public key per line, `#` starts a comment. `--list` prints the
/// signers in that form.
pub fn run(file: &str, args: &[String]) -> Result<String, CliError> {
    if let [flag] = args
        && flag == "--list"
    {
        return list(file);
    }
    let mut watch = SignerWatch::new(file);
    if let Some(path) = crate::state::check_memory(file, "signers") {
        watch = watch.remember(path);
    }
    match args {
        [] => {}
        [flag, keys] if flag == "--allow" => watch = watch.allow(read_keys(keys)?),
        _ => {
            return Err(CliError::Usage(
                "signer-check <file> [--allow <keys file> | --list]".into(),
            ));
        }
    }
    watch.run().map_err(|e| CliError::Failed(e.to_string()))
}

/// Every signer's key, one per line, ready to copy into an allow-list file.
fn list(file: &str) -> Result<String, CliError> {
    let audit = vathidb::store::audit_file(std::path::Path::new(file))?;
    let lines: Vec<String> = audit
        .signers
        .iter()
        .map(|s| {
            let retired = if s.retired { ", retired" } else { "" };
            format!("{}  # {} record(s){retired}", hex::encode(s.key), s.records)
        })
        .collect();
    Ok(lines.join("\n"))
}

fn read_keys(path: &str) -> Result<Vec<[u8; 32]>, CliError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| CliError::Failed(format!("{path}: {e}")))?;
    text.lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter(|l| !l.is_empty())
        .map(|l| {
            decode_hex::<32>(&l.to_ascii_lowercase())
                .ok_or_else(|| CliError::Failed(format!("not a key: {l}")))
        })
        .collect()
}
