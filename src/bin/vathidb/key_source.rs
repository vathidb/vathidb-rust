//! Where the second secret comes from: `--key-file <path>` or `--key-command <program>`.

use vathidb::crypto::{KeyCommand, KeyService};
use vathidb::{KeyFile, store};

use crate::CliError;

/// The second secret named on the command line.
pub enum KeySource {
    File(String),
    Command(String),
    /// A member key, instead of the password.
    Member(String),
}

impl KeySource {
    /// Take the option off the front of the arguments, if it is there.
    pub fn parse(args: &[String]) -> (Option<Self>, &[String]) {
        match args {
            [flag, path, rest @ ..] if flag == "--key-file" => {
                (Some(KeySource::File(path.clone())), rest)
            }
            [flag, program, rest @ ..] if flag == "--key-command" => {
                (Some(KeySource::Command(program.clone())), rest)
            }
            [flag, path, rest @ ..] if flag == "--member-key" => {
                (Some(KeySource::Member(path.clone())), rest)
            }
            _ => (None, args),
        }
    }

    /// The option's name, for messages.
    pub fn flag(&self) -> &'static str {
        match self {
            KeySource::File(_) => "--key-file",
            KeySource::Command(_) => "--key-command",
            KeySource::Member(_) => "--member-key",
        }
    }

    /// Read the key file, or ask the program for the key of the database at `db`.
    pub fn load(&self, db: &str) -> Result<KeyFile, CliError> {
        match self {
            KeySource::File(p) => {
                KeyFile::load(p).map_err(|e| CliError::Failed(format!("key file {p}: {e}")))
            }
            KeySource::Command(p) => ask(p, db),
            KeySource::Member(_) => Err(CliError::Usage(
                "--member-key opens instead of the password, not with it".into(),
            )),
        }
    }
}

/// The key `program` gives the database at `db`, which must exist: the key depends on its salt.
pub fn ask(program: &str, db: &str) -> Result<KeyFile, CliError> {
    with_salt(program, db, KeyFile::from_service)
}

/// Like `ask`, but asks twice and refuses a program whose answer changes.
pub fn enrol(program: &str, db: &str) -> Result<KeyFile, CliError> {
    with_salt(program, db, KeyFile::enrol_service)
}

type FromService = fn(&dyn KeyService, &[u8]) -> Result<KeyFile, vathidb::VathiDbError>;

fn with_salt(program: &str, db: &str, get: FromService) -> Result<KeyFile, CliError> {
    let salt = store::database_salt(db.as_ref()).map_err(|e| {
        CliError::Failed(format!("{db}: {e}; create it first, without a key command"))
    })?;
    get(&KeyCommand::new(program), &salt)
        .map_err(|e| CliError::Failed(format!("key command {program}: {e}")))
}
