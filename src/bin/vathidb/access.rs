//! Commands that change how a database is unlocked: password, key file and recovery.

use vathidb::store::SlotKind;
use vathidb::{KeyFile, Store};

use crate::commands::Command;
use crate::{CliError, password, unreadable};

/// Apply the unlock change `command` asks for, after the store is open.
pub fn apply(
    command: &Command,
    store: &mut Store,
    file: &str,
    password: &[u8],
    key_file: Option<&KeyFile>,
) -> Result<(), CliError> {
    match command {
        Command::Passwd | Command::Recover => {
            let new = password::read_new().map_err(|e| unreadable("new password", e))?;
            match key_file {
                // The key file stays required, now with the new password.
                Some(key) => store.use_key_file(new.as_bytes(), key)?,
                // After recovery a lost key file is dropped; the new password alone opens it.
                None if store.uses_key_file() => store.stop_using_key_file(new.as_bytes())?,
                None => store.change_password(new.as_bytes())?,
            }
        }
        Command::UseKeyFile(path) => {
            let key = KeyFile::generate();
            // Saved before the database changes, so a failed save never locks anyone out.
            key.save(path)
                .map_err(|e| CliError::Failed(format!("{path}: {e}")))?;
            store.use_key_file(password, &key)?;
        }
        Command::UseKeyService(program) => {
            // A lost, reset or replaced device would otherwise lock the owner out for good.
            if !store.key_slots().contains(&SlotKind::Recovery) {
                return Err(CliError::Failed(format!(
                    "make a recovery key first (vathidb recovery-key {file}): it is the only \
                     way back in if the device is lost or reset"
                )));
            }
            let key = crate::key_source::enrol(program, file)?;
            store.use_key_file(password, &key)?;
        }
        Command::DropKeyFile => store.stop_using_key_file(password)?,
        _ => {}
    }
    Ok(())
}
