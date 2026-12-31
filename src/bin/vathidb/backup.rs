//! `backup` and `restore-test`: the backup clerk and restore tester, no password needed.

use vathidb::workers::{Backup, RestoreTester, Worker};

use crate::CliError;

/// `backup <file> <dir> [--keep N]`: save a verified copy and prune old ones.
pub fn backup(file: &str, args: &[String]) -> Result<String, CliError> {
    let usage = || CliError::Usage("backup <file> <dir> [--keep N]".into());
    let mut clerk = match args {
        [dir] if !dir.is_empty() => Backup::new(file, dir),
        [dir, flag, n] if flag == "--keep" && !dir.is_empty() => match n.parse::<usize>() {
            Ok(n) if n > 0 => Backup::new(file, dir).keep(n),
            _ => {
                return Err(CliError::Usage(
                    "--keep needs a whole number above 0".into(),
                ));
            }
        },
        _ => return Err(usage()),
    };
    clerk
        .run()
        .map_err(|e| named(e, &format!("{file} to {}", args[0])))
}

/// A file error with the files it was about, which the system's words leave out.
fn named(e: vathidb::VathiDbError, what: &str) -> CliError {
    match e {
        vathidb::VathiDbError::Io(e) => CliError::Failed(format!("{what}: {e}")),
        other => CliError::Failed(other.to_string()),
    }
}

/// `restore-test <dir>`: check that the newest backup restores.
pub fn restore_test(dir: &str) -> Result<String, CliError> {
    RestoreTester::new(dir).run().map_err(|e| named(e, dir))
}

/// `repair <file>`: cut a crash-damaged log back to its last good commit, no password needed.
pub fn repair(file: &str) -> Result<String, CliError> {
    let fail = |e: vathidb::VathiDbError| CliError::Failed(e.to_string());
    Ok(
        match vathidb::store::repair(std::path::Path::new(file)).map_err(fail)? {
            None => format!("{file} has no damage to repair"),
            Some(r) => format!(
                "repaired: kept {} bytes up to the last good commit, cut {} bytes; the damaged file \
             is kept as {}. If records committed after the damage are gone, the anchor will \
             refuse the file until you run accept-restore.",
                r.kept,
                r.dropped,
                r.saved_as.display()
            ),
        },
    )
}
