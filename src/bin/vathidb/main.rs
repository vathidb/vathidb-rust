//! CLI for records and documents. The password is prompted for, never passed as an argument.

mod access;
mod backup;
mod commands;
mod drill;
mod health;
mod key_source;
mod keys;
mod members;
mod output;
mod password;
mod query;
mod recovery;
mod serve;
mod signers;
mod state;
mod verify;
mod watch;
mod witnesses;

use std::io::{self, IsTerminal};
use std::path::Path;
use std::process::ExitCode;

use commands::Command;
use key_source::KeySource;
use output::{for_terminal, say, tell};
use vathidb::Store;
use zeroize::Zeroizing;

const USAGE: &str =
    "usage: vathidb [--key-file <path> | --key-command <program> | --member-key <path>] <command> <file> [arguments]
  records:    (any <text> can be --file=<path>, as other users can see arguments;
              --text=<text> stores text that starts with --file= as written)
              put <text> | get <id> | verify [--full] | checkpoint | renew | publish <dir>
  documents:  insert <collection> <key> <text> | update <collection> <key> <text>
              delete <collection> <key> | doc <collection> <key>
              keys <collection> | history <collection> <key> | collections
  queries:    find <collection> [field=value | field>N | field^=text ...] [--sort [-]field]
                   [--select a,b] [--limit N]
              search <collection> <field> <words> [--limit N]
              sql 'SELECT a, COUNT(*) FROM <collection> WHERE ... GROUP BY a ORDER BY ... LIMIT N'
  access:     passwd | recovery-key [--split k/n] | recover
              use-key-file <new key file> | use-key-command <program> | drop-key-file
              (the program gets a challenge in hex on stdin and prints the answer in hex)
  members:    member-key <new key file>   (makes a member key; prints the public key to give the owner)
              add-member <public key or its file> | remove-members
  restore:    accept-restore   (accepts a backup or older copy put back on purpose)
              repair   (cuts a crash-damaged file back to its last good commit; no password)
              (a member opens with --member-key instead of the password)
  signatures: enable-slh
  witness:    witness <anchor folder> [address] [--enrolled-only]   (serves rollback anchors;
                   clients set VATHIDB_WITNESS=host:port)
              anchor-owner   (prints the line the witness operator enrols for this database)
              witness-enrol <anchor folder> <salt> <owner key>   (only that owner may save there)
              witness-key <anchor folder>   (the line for a VATHIDB_TRUST policy file)
              witness-vkey <anchor folder>  (its key for standard checkpoint tools)
              check-log <log folder> <vkey> [newer vkeys]  (no password: checks a published history)
  workers:    watch [--once | seconds]   (no password: checks chain and signatures)
              backup <dir> [--keep N] | restore-test   (restore-test takes the backup dir)
              health [--max-bytes N] [--backups <dir>] | key-check [--min-memory-kib N]
              signer-check [--allow <keys file> | --list] | tamper-drill [--rounds N]
Secrets are prompted for, or read from stdin when piped, one per line.";

/// What went wrong, and which exit code to use.
enum CliError {
    Usage(String),
    Failed(String),
}

impl From<vathidb::VathiDbError> for CliError {
    fn from(e: vathidb::VathiDbError) -> Self {
        CliError::Failed(e.to_string())
    }
}

fn main() -> ExitCode {
    // A crash must not write the keys in memory to a core dump file.
    #[cfg(unix)]
    let _ = rlimit::setrlimit(rlimit::Resource::CORE, 0, 0);
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect();
    let Ok(args) = args else {
        tell(&format!(
            "an argument is not valid text; use names in UTF-8\n{USAGE}"
        ));
        return ExitCode::from(2);
    };
    // Asked for on their own, help and the version go to stdout and succeed.
    if let Some(text) = output::asked(&args, USAGE) {
        return match say(&text, false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tell(&format!("error: could not print: {e}"));
                ExitCode::FAILURE
            }
        };
    }
    match run(&args) {
        // List commands with nothing to show print nothing, not an empty line.
        Ok(msg) if msg.is_empty() => ExitCode::SUCCESS,
        Ok(msg) => {
            // The output can hold a new recovery key, so every copy is wiped when dropped.
            let msg = Zeroizing::new(msg);
            let msg = match io::stdout().is_terminal() {
                true => Zeroizing::new(for_terminal(&msg)),
                false => msg,
            };
            // A new recovery key that nobody saw is lost: the old one no longer opens the database.
            let must_be_seen = KeySource::parse(&args)
                .1
                .first()
                .is_some_and(|c| c == "recovery-key");
            match say(&msg, must_be_seen) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    tell(&format!("error: could not print the result: {e}"));
                    tell(match must_be_seen {
                        true => "the new recovery key was not shown; run recovery-key again",
                        false => "the command itself finished: any change it made is saved",
                    });
                    ExitCode::FAILURE
                }
            }
        }
        Err(CliError::Usage(msg)) => {
            tell(&format!("{msg}\n{USAGE}"));
            ExitCode::from(2)
        }
        Err(CliError::Failed(msg)) => {
            // Errors can quote what a file or a witness sent, so they are escaped too.
            tell(&format!("error: {}", for_terminal(&msg)));
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<String, CliError> {
    let (key, args) = KeySource::parse(args);
    let [cmd, file, rest @ ..] = args else {
        return Err(CliError::Usage("missing arguments".into()));
    };
    // A file name like a flag is a misplaced option, such as `verify --help`.
    if file.starts_with('-') {
        return Err(CliError::Usage(format!(
            "{file} is not a file name; options go before the command"
        )));
    }
    // Workers read the file without a password, so a key file means nothing to them.
    const NO_KEY_FILE: [&str; 13] = [
        "witness-enrol",
        "member-key",
        "watch",
        "signer-check",
        "tamper-drill",
        "health",
        "backup",
        "restore-test",
        "repair",
        "witness",
        "witness-key",
        "witness-vkey",
        "check-log",
    ];
    if let Some(key) = key.as_ref().filter(|_| NO_KEY_FILE.contains(&cmd.as_str())) {
        return Err(CliError::Usage(format!(
            "{cmd} does not use {}",
            key.flag()
        )));
    }
    let on_file = [
        "watch",
        "signer-check",
        "tamper-drill",
        "key-check",
        "health",
        "backup",
    ];
    if on_file.contains(&cmd.as_str()) && !Path::new(file).exists() {
        return Err(CliError::Failed(format!("no database at {file}")));
    }
    match cmd.as_str() {
        "restore-test" if !rest.is_empty() => {
            return Err(CliError::Usage(
                "restore-test takes only the backup folder".into(),
            ));
        }
        "watch" => return watch::run(file, rest),
        "signer-check" => return signers::run(file, rest),
        "tamper-drill" => return drill::run(file, rest),
        "key-check" => return keys::run(file, key.as_ref(), rest),
        "health" => return health::run(file, rest),
        "backup" => return backup::backup(file, rest),
        "restore-test" if rest.is_empty() => return backup::restore_test(file),
        "witness" => return serve::witness(file, rest),
        "witness-enrol" => return serve::enrol(file, rest),
        "check-log" if !rest.is_empty() => return witnesses::check_log(file, rest),
        "check-log" => {
            return Err(CliError::Usage(
                "check-log needs the database's verifier key after the folder".into(),
            ));
        }
        "repair" | "witness-key" | "member-key" | "witness-vkey" if !rest.is_empty() => {
            return Err(CliError::Usage(format!(
                "{cmd} takes only the {file_kind}",
                file_kind = match cmd.as_str() {
                    "repair" => "database",
                    "member-key" => "new key file",
                    _ => "anchor folder",
                }
            )));
        }
        "repair" => return backup::repair(file),
        "witness-key" => return witnesses::key_line(file),
        "member-key" => return members::new_key(file),
        "witness-vkey" => return witnesses::vkey_line(file),
        _ => {}
    }
    let command = Command::parse(cmd, rest)?;
    let is_new = !Path::new(file).exists();
    if is_new && command.needs_existing() {
        return Err(CliError::Failed(format!("no database at {file}")));
    }
    // Said before the password is typed, not after.
    if is_new
        && let Some(parent) = Path::new(file).parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(CliError::Failed(format!(
            "no folder {} for {file}",
            parent.display()
        )));
    }
    let options = Store::options().anchor(witnesses::chosen(is_new)?);
    let options = options
        .full_verify(command.full_verify())
        .accept_older_copy(command.accepts_older_copy())
        .existing_only(!is_new || command.needs_existing());
    if let Some(KeySource::Member(path)) = &key {
        // Only the owner changes how the database is unlocked.
        if command.changes_access() {
            return Err(CliError::Failed(format!(
                "{cmd} needs the owner's password"
            )));
        }
        if is_new {
            return Err(CliError::Failed(format!("no database at {file}")));
        }
        let mut store = options.open_with_member_key(file, &members::load(path)?)?;
        return command.run(&mut store);
    }
    // Recovery makes the key program's answer required again, so it is asked twice, as on enrol.
    let key_file = match (&key, matches!(command, Command::Recover)) {
        (Some(KeySource::Command(program)), true) => Some(key_source::enrol(program, file)?),
        (key, _) => key.as_ref().map(|k| k.load(file)).transpose()?,
    };
    let mut secret = Zeroizing::new(String::new());
    let mut store = if matches!(command, Command::Recover) {
        options.open_with_recovery_key(file, &recovery::read()?)?
    } else {
        secret =
            password::read(is_new && command.writes()).map_err(|e| unreadable("password", e))?;
        match &key_file {
            Some(key) => options.open_with_key_file(file, secret.as_bytes(), key)?,
            None => options.open(file, secret.as_bytes())?,
        }
    };
    access::apply(
        &command,
        &mut store,
        file,
        secret.as_bytes(),
        key_file.as_ref(),
    )?;
    command.run(&mut store)
}

pub(crate) fn unreadable(what: &str, e: io::Error) -> CliError {
    CliError::Failed(format!("could not read {what}: {e}"))
}
