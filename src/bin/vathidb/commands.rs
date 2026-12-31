//! Command parsing (before the password is asked for) and execution.

use vathidb::Store;
use vathidb::query::Query;

use crate::CliError;

/// One CLI command, with its arguments already checked.
pub enum Command {
    Put(String),
    Get(u64),
    /// Re-check every record; with `--full`, also rebuild the index and check the checkpoint.
    Verify(bool),
    Checkpoint,
    /// The salt and anchor owner key a witness operator enrols.
    AnchorOwner,
    Renew,
    Publish(String),
    Insert(String, String, String),
    Update(String, String, String),
    Delete(String, String),
    Doc(String, String),
    Keys(String),
    History(String, String),
    Collections,
    /// Documents of a collection meeting conditions, sorted and limited.
    Find(Query),
    /// A query in the SQL subset.
    Sql(String),
    /// Ranked full-text search: collection, field, words, at most this many.
    Search(String, String, String, usize),
    /// Change the password (asks for the current one, then the new one).
    Passwd,
    /// Create a recovery key, replacing any earlier one; split into k of n shares if given.
    RecoveryKey(Option<(u8, u8)>),
    /// Open with the recovery key and set a new password.
    Recover,
    /// Create a key file at this path and require it from now on.
    UseKeyFile(String),
    /// Require a key held by a program from now on.
    UseKeyService(String),
    /// Go back to the password alone (open with `--key-file` or `--key-command`).
    DropKeyFile,
    /// Add an SLH-DSA signature to the owner's records from now on.
    EnableSlh,
    /// Let the holder of a member key open the database (its public key, as text or a file).
    AddMember(String),
    /// Remove every member's way in.
    RemoveMembers,
    AcceptRestore,
}

impl Command {
    /// Parse `cmd` and its arguments; usage errors come back before any password prompt.
    pub fn parse(cmd: &str, args: &[String]) -> Result<Self, CliError> {
        // Exactly `n` arguments: a missing one or an extra one is a usage error, never dropped.
        let need = |n: usize| -> Result<&[String], CliError> {
            match args.len() {
                l if l == n => Ok(args),
                l if l < n => Err(CliError::Usage(format!(
                    "{cmd} needs {} more argument(s), {n} in all after the file",
                    n - l
                ))),
                _ => Err(CliError::Usage(format!(
                    "{cmd} takes {n} argument(s) after the file"
                ))),
            }
        };
        Ok(match cmd {
            "put" => Command::Put(stored_text(&need(1)?[0])?),
            "get" => Command::Get(parse_id(&need(1)?[0])?),
            "verify" => match args {
                [] => Command::Verify(false),
                [f] if f == "--full" => Command::Verify(true),
                _ => return Err(CliError::Usage("verify takes only --full".into())),
            },
            "checkpoint" => need(0).map(|_| Command::Checkpoint)?,
            "anchor-owner" => need(0).map(|_| Command::AnchorOwner)?,
            "renew" => need(0).map(|_| Command::Renew)?,
            "publish" => Command::Publish(need(1)?[0].clone()),
            "insert" => {
                let a = need(3)?;
                Command::Insert(a[0].clone(), a[1].clone(), stored_text(&a[2])?)
            }
            "update" => {
                let a = need(3)?;
                Command::Update(a[0].clone(), a[1].clone(), stored_text(&a[2])?)
            }
            "delete" => {
                let a = need(2)?;
                Command::Delete(a[0].clone(), a[1].clone())
            }
            "doc" => {
                let a = need(2)?;
                Command::Doc(a[0].clone(), a[1].clone())
            }
            "keys" => Command::Keys(need(1)?[0].clone()),
            "history" => {
                let a = need(2)?;
                Command::History(a[0].clone(), a[1].clone())
            }
            "collections" => need(0).map(|_| Command::Collections)?,
            "find" => Command::Find(crate::query::parse_find(args)?),
            "sql" => Command::Sql(need(1)?[0].clone()),
            "search" => {
                let (c, f, words, n) = crate::query::parse_search(args)?;
                Command::Search(c, f, words, n)
            }
            "passwd" => need(0).map(|_| Command::Passwd)?,
            "recovery-key" => Command::RecoveryKey(crate::recovery::parse_split(args)?),
            "recover" => need(0).map(|_| Command::Recover)?,
            "use-key-file" => Command::UseKeyFile(need(1)?[0].clone()),
            "use-key-command" => Command::UseKeyService(need(1)?[0].clone()),
            "drop-key-file" => need(0).map(|_| Command::DropKeyFile)?,
            "enable-slh" => need(0).map(|_| Command::EnableSlh)?,
            "add-member" => Command::AddMember(need(1)?[0].clone()),
            "remove-members" => need(0).map(|_| Command::RemoveMembers)?,
            "accept-restore" => need(0).map(|_| Command::AcceptRestore)?,
            other => return Err(CliError::Usage(format!("unknown command: {other}"))),
        })
    }

    /// True for `verify --full`, which opens without trusting the checkpoint.
    pub fn full_verify(&self) -> bool {
        matches!(self, Command::Verify(true))
    }

    /// True for the command that accepts an older copy put back on purpose.
    pub fn accepts_older_copy(&self) -> bool {
        matches!(self, Command::AcceptRestore)
    }

    /// True if the command writes, so a new database is created with a confirmed password.
    pub fn writes(&self) -> bool {
        matches!(
            self,
            Command::Put(_) | Command::Insert(..) | Command::Update(..) | Command::Delete(..)
        )
    }

    /// True if the command changes who can open the database or how.
    pub fn changes_access(&self) -> bool {
        matches!(
            self,
            Command::Passwd
                | Command::Recover
                | Command::RecoveryKey(_)
                | Command::UseKeyFile(_)
                | Command::UseKeyService(_)
                | Command::DropKeyFile
                | Command::AddMember(_)
                | Command::RemoveMembers
                | Command::AcceptRestore
        )
    }

    /// True unless the command writes records, so reads and access changes never create a file.
    pub fn needs_existing(&self) -> bool {
        !self.writes()
    }

    /// Run the command against an open store; returns what to print.
    pub fn run(self, store: &mut Store) -> Result<String, CliError> {
        let me = store.owner_identity();
        Ok(match self {
            Command::Put(text) => format!("stored record {}", store.put(&me, text.as_bytes())?),
            Command::Get(id) => text(&store.get(id)?, &format!("record {id}"))?,
            Command::Verify(full) => crate::verify::run(store, full)?,
            Command::Publish(dir) => {
                let head = store.publish(std::path::Path::new(&dir))?;
                format!("published {} records to {dir}", head.count)
            }
            Command::Renew => {
                let r = store.renew()?;
                format!(
                    "renewed the first {} record(s) with SLH-DSA-SHA2-256s",
                    r.count
                )
            }
            // Only signature lines may follow a signed note's blank line, so the key goes apart.
            Command::AnchorOwner => {
                format!("{} {}", hex::encode(store.salt()), store.anchor_owner())
            }
            Command::Checkpoint => {
                crate::output::tell(&format!("verifier key: {}", store.checkpoint_vkey().trim()));
                store.signed_checkpoint().trim_end().to_owned()
            }
            Command::Insert(c, k, text) => {
                format!(
                    "inserted {c}/{k} as record {}",
                    store.insert(&me, &c, &k, text.as_bytes())?
                )
            }
            Command::Update(c, k, text) => {
                format!(
                    "updated {c}/{k} as record {}",
                    store.update(&me, &c, &k, text.as_bytes())?
                )
            }
            Command::Delete(c, k) => {
                format!("deleted {c}/{k} as record {}", store.delete(&me, &c, &k)?)
            }
            Command::Doc(c, k) => text(&store.get_doc(&c, &k)?, &format!("{c}/{k}"))?,
            Command::Keys(c) => store.keys(&c).join("\n"),
            Command::History(c, k) => join_ids(&store.history(&c, &k)),
            Command::Collections => store.collections().join("\n"),
            Command::Find(q) => crate::query::show_rows(&store.find(&q)?),
            Command::Sql(text) => crate::query::show_rows(&store.sql(&text)?),
            Command::Search(c, f, words, n) => crate::query::search(store, &c, &f, &words, n)?,
            Command::Passwd | Command::Recover => "password changed".into(),
            Command::UseKeyFile(path) => format!(
                "key file saved to {path}; this database now needs it with the password. \
                 Keep a copy away from the database file, or make a recovery key."
            ),
            Command::UseKeyService(program) => format!(
                "this database now needs the key held by {program} with the password. \
                 Keep the recovery key safe: it is the way back in if that key is ever lost."
            ),
            Command::EnableSlh => {
                store.enable_slh(&me)?;
                "SLH-DSA on: new records are also signed with a hash-based signature".into()
            }
            Command::DropKeyFile => "key file no longer needed; the password alone opens it".into(),
            Command::AddMember(key) => {
                let before = store.member_count();
                store.add_member(&crate::members::public_key(&key)?)?;
                let now = store.member_count();
                let what = if now == before {
                    "already a member"
                } else {
                    "member added"
                };
                format!("{what}; {now} member(s) can open it")
            }
            Command::AcceptRestore => format!(
                "accepted: this copy, with {} records, is now the anchored state; \
                 records written after it are given up",
                store.len()
            ),
            Command::RemoveMembers => {
                store.remove_members()?;
                "members removed; what they already read stays read".into()
            }
            Command::RecoveryKey(split) => match store.add_recovery_key() {
                Ok(key) => crate::recovery::show(&key, split)?,
                Err(e) => {
                    // The file already holds the new key, so it is shown even though saving failed.
                    if let Some(key) = e.recovery_key() {
                        println!(
                            "{}",
                            *zeroize::Zeroizing::new(crate::recovery::show(key, split)?)
                        );
                    }
                    return Err(e.into());
                }
            },
        })
    }
}

fn parse_id(arg: &str) -> Result<u64, CliError> {
    arg.parse()
        .map_err(|_| CliError::Usage(format!("invalid record id: {arg}")))
}

fn join_ids(ids: &[u64]) -> String {
    ids.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Stored bytes as text; bytes that are not UTF-8 are refused, never changed on the way out.
fn text(bytes: &[u8], what: &str) -> Result<String, CliError> {
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        CliError::Failed(format!(
            "{what} holds bytes that are not text, so it can't be printed exactly; read it \
             with the library"
        ))
    })
}

/// The text to store: as given, read from a file for `--file=<path>` (kept out of the process
/// list and the shell history), or after `--text=` exactly as written, even if it looks like a flag.
fn stored_text(arg: &str) -> Result<String, CliError> {
    if let Some(text) = arg.strip_prefix("--text=") {
        return Ok(text.to_owned());
    }
    match arg.strip_prefix("--file=") {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|e| CliError::Failed(format!("{path}: {e}")))
        }
        None => Ok(arg.to_owned()),
    }
}
