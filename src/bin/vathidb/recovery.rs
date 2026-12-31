//! Recovery keys on the command line: whole, or split into shares that any k of n people hold.

use vathidb::{RecoveryKey, RecoveryShare};

use crate::CliError;
use crate::password;

/// `--split k/n` after `recovery-key`, if given.
pub fn parse_split(args: &[String]) -> Result<Option<(u8, u8)>, CliError> {
    let usage = || CliError::Usage("recovery-key takes --split k/n, such as --split 3/5".into());
    match args {
        [] => Ok(None),
        [flag, kn] if flag == "--split" => {
            let (k, n) = kn.split_once('/').ok_or_else(usage)?;
            let k: u8 = k.parse().map_err(|_| usage())?;
            let n: u8 = n.parse().map_err(|_| usage())?;
            // Checked before the key is replaced, so a bad split never leaves nobody holding it.
            match (2..=n).contains(&k) {
                true => Ok(Some((k, n))),
                false => Err(CliError::Usage("--split k/n needs 2 <= k <= n".into())),
            }
        }
        _ => Err(usage()),
    }
}

/// What to show for a new recovery key: the key, or its shares. Built in one buffer reserved up front, so no partial copy is freed unwiped.
pub fn show(key: &RecoveryKey, split: Option<(u8, u8)>) -> Result<String, CliError> {
    let Some((k, n)) = split else {
        let intro = "Recovery key (write it down and keep it offline; it opens this database \
             without the password, and replaces any earlier recovery key):\n";
        let text = key.to_text();
        let mut out = String::with_capacity(intro.len() + text.len());
        out.push_str(intro);
        out.push_str(&text);
        return Ok(out);
    };
    let shares = key.split(k, n)?;
    let texts: Vec<_> = shares.iter().map(|s| s.to_text()).collect();
    let intro = format!(
        "Recovery key split into {n} shares; any {k} open this database without the password. \
         Give each share to a different person; it replaces any earlier recovery key:"
    );
    let lines: usize = texts.iter().map(|t| t.len() + 32).sum();
    let mut out = String::with_capacity(intro.len() + lines);
    out.push_str(&intro);
    for (i, text) in texts.iter().enumerate() {
        out.push_str(&format!("\nShare {} of {n}: ", i + 1));
        out.push_str(text);
    }
    Ok(out)
}

/// Read a recovery key, or shares one per line until there are enough.
pub fn read() -> Result<RecoveryKey, CliError> {
    let first = password::read_recovery_key().map_err(|e| crate::unreadable("recovery key", e))?;
    let prefix = first.trim_start().get(..14);
    let is_share = prefix.is_some_and(|p| p.eq_ignore_ascii_case("vathidb-share-"));
    if !is_share {
        return Ok(RecoveryKey::parse(&first)?);
    }
    let mut shares = vec![RecoveryShare::parse(&first)?];
    while shares.len() < shares[0].needed() as usize {
        let next = password::read_share().map_err(|e| crate::unreadable("share", e))?;
        shares.push(RecoveryShare::parse(&next)?);
    }
    Ok(RecoveryKey::combine(&shares)?)
}
