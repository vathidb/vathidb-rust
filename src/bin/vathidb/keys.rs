//! `key-check`: run the key keeper once, no password needed.

use vathidb::KdfParams;
use vathidb::crypto::KeyCommand;
use vathidb::workers::{KeyKeeper, Worker};

use crate::CliError;
use crate::key_source::KeySource;

/// `[--key-file <path> | --key-command <program>] key-check <file> [--min-memory-kib N]`: report key safety problems.
pub fn run(file: &str, key: Option<&KeySource>, args: &[String]) -> Result<String, CliError> {
    let mut keeper = KeyKeeper::new(file);
    if let Some(path) = crate::state::check_memory(file, "keys") {
        keeper = keeper.remember(path);
    }
    keeper = match key {
        Some(KeySource::File(path)) => keeper.key_file(path),
        Some(KeySource::Command(program)) => keeper.key_service(KeyCommand::new(program)),
        Some(KeySource::Member(_)) => {
            let why = "key-check checks the owner's key file or key program, not a member key";
            return Err(CliError::Usage(why.into()));
        }
        None => keeper,
    };
    match args {
        [] => {}
        [flag, n] if flag == "--min-memory-kib" => {
            let memory_kib = n
                .parse()
                .map_err(|_| CliError::Usage(format!("invalid memory: {n}")))?;
            keeper = keeper.min_kdf(KdfParams {
                memory_kib,
                ..KdfParams::default()
            });
        }
        _ => {
            return Err(CliError::Usage(
                "key-check <file> [--min-memory-kib N]".into(),
            ));
        }
    }
    keeper.run().map_err(|e| CliError::Failed(e.to_string()))
}
