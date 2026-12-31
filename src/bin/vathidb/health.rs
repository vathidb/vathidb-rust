//! `health`: run the health monitor once, no password needed.

use vathidb::workers::{Health, Worker};

use crate::CliError;

/// `health <file> [--max-bytes N] [--backups <dir>]`: report problems or the file's size.
pub fn run(file: &str, args: &[String]) -> Result<String, CliError> {
    let usage = || CliError::Usage("health <file> [--max-bytes N] [--backups <dir>]".into());
    let mut health = Health::new(file);
    for pair in args.chunks(2) {
        health = match pair {
            [flag, n] if flag == "--max-bytes" => health.max_bytes(n.parse().map_err(|_| usage())?),
            [flag, dir] if flag == "--backups" => health.backups(dir),
            _ => return Err(usage()),
        };
    }
    health.run().map_err(|e| CliError::Failed(e.to_string()))
}
