//! What the CLI prints: results on stdout, messages on stderr, escaped for a terminal.

use std::io::{self, Write};

/// Print one line. A reader that closed the pipe is not an error, unless the line must be seen.
pub(crate) fn say(line: &str, must_be_seen: bool) -> io::Result<()> {
    match writeln!(io::stdout().lock(), "{line}") {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe && !must_be_seen => Ok(()),
        other => other,
    }
}

/// Show control and text-direction characters as escapes, so stored data can't send commands
/// to the terminal or disguise what it says. Output to a pipe or file stays byte-exact.
pub(crate) fn for_terminal(msg: &str) -> String {
    // Written into one buffer, so text such as a recovery key leaves no copies behind.
    let mut out = String::with_capacity(msg.len());
    for c in msg.chars() {
        match c {
            '\n' | '\t' => out.push(c),
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => out.extend(c.escape_unicode()),
            // Direction marks, line separators and invisible format characters.
            '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{2028}' | '\u{2029}' => {
                out.extend(c.escape_unicode())
            }
            '\u{00AD}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' => out.extend(c.escape_unicode()),
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out
}

/// Write a line to stderr; if nobody reads it any more, there is no one left to tell.
pub(crate) fn tell(line: &str) {
    let _ = writeln!(io::stderr().lock(), "{line}");
}

/// The text for `--help` or `--version` given on their own, if that is what was asked.
pub(crate) fn asked(args: &[String], usage: &str) -> Option<String> {
    match args {
        [a] if a == "--help" || a == "-h" => Some(usage.to_owned()),
        [a] if a == "--version" || a == "-V" => {
            Some(format!("vathidb {}", env!("CARGO_PKG_VERSION")))
        }
        _ => None,
    }
}
