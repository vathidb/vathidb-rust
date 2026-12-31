//! `vathidb verify [--full]`.

use vathidb::Store;
use vathidb::store::CheckpointCheck;

use crate::CliError;

/// Re-check every hash link, signature and signer; with `full`, the store was opened without
/// the checkpoint, so also compare the checkpoint with the records.
pub fn run(store: &Store, full: bool) -> Result<String, CliError> {
    store.verify()?;
    let renewed = match store.renewals()?.last() {
        Some(r) => format!("; the first {} record(s) renewed", r.count),
        None => String::new(),
    };
    let ok = format!(
        "ok: {} records, chain and signatures valid{renewed}",
        store.len()
    );
    if !full {
        return Ok(ok);
    }
    let checkpoint = match store.check_checkpoint()? {
        CheckpointCheck::Missing => "no checkpoint".to_owned(),
        CheckpointCheck::Unused => "checkpoint unused: it fits an older log".to_owned(),
        CheckpointCheck::Unreadable => {
            "checkpoint unused: it can't be decrypted (damaged, or from another database)"
                .to_owned()
        }
        CheckpointCheck::Matches(n) => format!("checkpoint matches the first {n} records"),
        CheckpointCheck::Differs(why) => {
            return Err(CliError::Failed(format!(
                "checkpoint disagrees with the records: {why}"
            )));
        }
    };
    Ok(format!(
        "{ok}; index rebuilt from every record; {checkpoint}"
    ))
}
