//! A piped secret line: its line ending doesn't count toward the 4096-byte limit, and a byte
//! order mark in front stays part of it, so databases made with one keep opening.

mod common;

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn vathidb(args: &[&str], line: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vathidb"))
        .args(args)
        .env("VATHIDB_STATE_DIR", common::tmp("secret-line-state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(line);
    child.wait_with_output().unwrap()
}

#[test]
fn a_secret_of_exactly_4096_bytes_with_a_line_ending_is_accepted() {
    let path = common::tmp("secret-line-4096");
    let secret: String = (0..4096)
        .map(|i| (b'a' + (i * 7 % 26) as u8) as char)
        .collect();
    for ending in ["\n", "\r\n"] {
        let _ = std::fs::remove_file(&path);
        let line = format!("{secret}{ending}");
        let out = vathidb(&["put", path.to_str().unwrap(), "Pooja"], line.as_bytes());
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let too_long = format!("{secret}x\n");
    let out = vathidb(&["get", path.to_str().unwrap(), "0"], too_long.as_bytes());
    assert!(String::from_utf8_lossy(&out.stderr).contains("too long"));
}

#[test]
fn a_database_made_with_a_byte_order_mark_in_its_password_still_opens() {
    let path = common::tmp("secret-line-bom");
    let password = "\u{feff}Pooja-Gosika-tide-41-orbit";
    {
        let mut s = common::open(&path, password.as_bytes()).unwrap();
        let me = s.owner_identity();
        s.put(&me, b"Pooja").unwrap();
    }
    let out = vathidb(
        &["get", path.to_str().unwrap(), "0"],
        format!("{password}\n").as_bytes(),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "Pooja");
}
