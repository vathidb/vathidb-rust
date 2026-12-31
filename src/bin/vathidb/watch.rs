//! `watch`: run the background verifier on a database, no password needed.

use std::io::{self, Write};
use std::time::Duration;

use vathidb::workers::{self, Verifier, Worker};

use crate::CliError;

const DEFAULT_INTERVAL_SECS: u64 = 60;

/// `watch <file> [--once | seconds]`: check once, or every few seconds until stopped.
pub fn run(file: &str, args: &[String]) -> Result<String, CliError> {
    let once = args.iter().any(|a| a == "--once");
    let rest: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--once")
        .collect();
    // --once takes no interval, and an interval comes alone.
    if rest.len() > 1 || (once && (args.len() > 1)) {
        return Err(CliError::Usage("watch <file> [--once | seconds]".into()));
    }
    if once {
        return Verifier::new(file)
            .run()
            .map_err(|e| CliError::Failed(e.to_string()));
    }
    let secs = match rest.first() {
        Some(s) => s
            .parse()
            .map_err(|_| CliError::Usage(format!("invalid interval: {s}")))?,
        None => DEFAULT_INTERVAL_SECS,
    };
    follow(file, Duration::from_secs(secs.max(1)))
}

/// Print one line per check; stop at the first problem.
fn follow(file: &str, interval: Duration) -> Result<String, CliError> {
    let handle = workers::spawn(Verifier::new(file), interval);
    for report in handle.reports.iter() {
        match report.result {
            Ok(msg) => match writeln!(io::stdout(), "{}: {msg}", report.worker) {
                // Nobody reads the reports any more, so stop.
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
                Err(e) => return Err(CliError::Failed(format!("could not print: {e}"))),
                Ok(()) => {}
            },
            Err(e) => return Err(CliError::Failed(format!("{}: {e}", report.worker))),
        }
    }
    Ok(String::new())
}
