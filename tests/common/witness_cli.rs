//! A witness in a thread, and the CLI run with chosen environment variables.

use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use vathidb::witness::{Book, serve};

pub const PW: &str = "Tq8-vexed-Lunar-orbit-51";

/// A witness serving from `dir`; returns its address.
pub fn witness(dir: &Path) -> String {
    let _ = std::fs::remove_dir_all(dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let book = Book::new(dir).unwrap();
    std::thread::spawn(move || serve(listener, book));
    address
}

/// Run the CLI with its state in `state`, these environment variables and the password on stdin.
pub fn vathidb_in(state: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(args)
        .env_remove("VATHIDB_WITNESS")
        .env_remove("VATHIDB_TRUST")
        .env("VATHIDB_STATE_DIR", state)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    child.wait_with_output().unwrap()
}
