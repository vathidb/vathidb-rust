//! `tamper-drill`: attack an in-memory copy of the file and check every change is caught.

use vathidb::workers::{TamperDrill, Worker};

use crate::CliError;

/// `tamper-drill <file> [--rounds N]`: needs no password and never writes to the file.
pub fn run(file: &str, args: &[String]) -> Result<String, CliError> {
    let usage = || CliError::Usage("tamper-drill <file> [--rounds N]".into());
    let drill = match args {
        [] => TamperDrill::new(file),
        [flag, n] if flag == "--rounds" => {
            let n: usize = n.parse().map_err(|_| usage())?;
            if n == 0 {
                return Err(usage());
            }
            TamperDrill::new(file).rounds(n)
        }
        _ => return Err(usage()),
    };
    let mut drill = drill;
    drill.run().map_err(|e| CliError::Failed(e.to_string()))
}
