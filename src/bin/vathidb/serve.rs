//! Running a rollback witness, and enrolling the databases it keeps anchors for.

use std::net::TcpListener;

use vathidb::witness;

use crate::CliError;
use crate::output::tell;

/// `vathidb witness <dir> [address] [--enrolled-only]`: keep anchors in `dir` for other
/// machines, until stopped.
pub fn witness(dir: &str, rest: &[String]) -> Result<String, CliError> {
    let strict = rest.iter().any(|a| a == "--enrolled-only");
    let rest: Vec<&String> = rest.iter().filter(|a| *a != "--enrolled-only").collect();
    let address = match rest[..] {
        [] => "127.0.0.1:7071",
        [a] => a.as_str(),
        _ => {
            return Err(CliError::Usage(
                "witness takes a folder, an address and --enrolled-only".into(),
            ));
        }
    };
    let listener = TcpListener::bind(address)
        .map_err(|e| CliError::Failed(format!("could not listen on {address}: {e}")))?;
    let only = if strict {
        ", enrolled databases only"
    } else {
        ""
    };
    tell(&format!(
        "rollback witness on {address}, anchors in {dir}{only}"
    ));
    witness::serve(listener, witness::Book::new(dir)?.enrolled_only(strict))
        .map_err(|e| CliError::Failed(e.to_string()))?;
    Ok(String::new())
}

/// `vathidb witness-enrol <dir> <salt> <owner>`: from now on only that owner, or its successor
/// after a key rotation, saves the database's anchor at this witness.
pub fn enrol(dir: &str, rest: &[String]) -> Result<String, CliError> {
    let [salt, owner] = rest else {
        return Err(CliError::Usage(
            "witness-enrol takes the anchor folder, the salt and the owner key (from anchor-owner)"
                .into(),
        ));
    };
    let salt = vathidb::encoding::decode_hex_vec(salt)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::Usage("the salt is not hex".into()))?;
    witness::enrol(dir.as_ref(), &salt, owner)?;
    Ok(format!(
        "enrolled; only that owner may save this database's anchor in {dir}"
    ))
}
