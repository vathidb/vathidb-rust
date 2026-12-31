//! Password and recovery key input that never appears in shell history or process lists.

use std::io::{self, IsTerminal, Read};

use zeroize::Zeroizing;

/// The longest secret line read; longer input is refused.
const MAX_LINE: u64 = 4096;

/// The current password: prompted for on the terminal (twice for a new store), or one line
/// from stdin when piped. A new store's password is checked for strength by the library.
pub fn read(confirm: bool) -> io::Result<Zeroizing<String>> {
    read_secret("Password: ", confirm)
}

/// A new password, entered twice on a terminal.
pub fn read_new() -> io::Result<Zeroizing<String>> {
    read_secret("New password: ", true)
}

/// A recovery key, hidden like a password.
pub fn read_recovery_key() -> io::Result<Zeroizing<String>> {
    read_secret("Recovery key: ", false)
}

/// One more recovery key share, hidden like a password.
pub fn read_share() -> io::Result<Zeroizing<String>> {
    read_secret("Next share: ", false)
}

fn read_secret(label: &str, confirm: bool) -> io::Result<Zeroizing<String>> {
    let secret = if io::stdin().is_terminal() {
        prompt(label, confirm)?
    } else {
        read_stdin_line()?
    };
    if secret.is_empty() {
        return Err(invalid("must not be empty"));
    }
    // The bytes are the password, and some letters can be typed in two forms that look alike.
    if confirm && !secret.is_ascii() {
        crate::output::tell(
            "note: this password has letters outside ASCII; an accented letter typed another way \
             (one character, or a letter plus an accent) will not match it",
        );
    }
    Ok(secret)
}

fn prompt(label: &str, confirm: bool) -> io::Result<Zeroizing<String>> {
    let first = Zeroizing::new(rpassword::prompt_password(label)?);
    if confirm {
        let second = Zeroizing::new(rpassword::prompt_password(format!("Confirm {label}"))?);
        if *first != *second {
            return Err(invalid("the two entries do not match"));
        }
    }
    Ok(first)
}

fn read_stdin_line() -> io::Result<Zeroizing<String>> {
    let mut line = unbuffered_line()?;
    let len = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(len);
    if line.len() as u64 > MAX_LINE {
        return Err(invalid(
            "the line is too long; a secret has at most 4096 bytes",
        ));
    }
    // A byte order mark stays part of the secret, so databases made with it keep opening.
    if line.starts_with('\u{feff}') {
        eprintln!("note: the secret starts with a byte order mark, which is kept as part of it");
    }
    Ok(line)
}

/// One line from stdin, read a byte at a time straight from the file, not through std's
/// process-wide buffer, which is never wiped. Endless input stops 3 bytes past the limit.
fn unbuffered_line() -> io::Result<Zeroizing<String>> {
    let limit = MAX_LINE as usize + 3;
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit));
    let mut input: Box<dyn Read> = match std::fs::File::open("/dev/stdin") {
        Ok(f) => Box::new(f),
        Err(_) => Box::new(io::stdin()),
    };
    let mut byte = Zeroizing::new([0u8; 1]);
    while bytes.len() < limit && input.read(&mut byte[..])? == 1 {
        bytes.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("the line is not valid UTF-8"))?;
    let mut line = Zeroizing::new(String::with_capacity(limit));
    line.push_str(text);
    Ok(line)
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}
