//! One private folder per test; secrets are piped on stdin, one per line.

use std::io::Write;
use std::process::{Command, Output, Stdio};

/// A password strong enough for a new database.
pub const PW: &str = "Tq8-vexed-Lunar-orbit-51";
/// A second strong password, for `passwd` and `recover`.
pub const NEW_PW: &str = "Mossy-kettle-Draft-97-quill";
/// A strong password that is not the database's.
pub const WRONG_PW: &str = "Pooja-Gosika-wrong-Guess-42";
/// Exit code for bad arguments.
pub const USAGE: i32 = 2;
/// Exit code for a command that ran and failed.
pub const FAILED: i32 = 1;

/// A fresh folder holding this test's databases and rollback anchors.
pub struct Env {
    pub dir: std::path::PathBuf,
}

impl Env {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("vathidb-qa-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Env { dir }
    }

    /// Absolute path of `name` inside this test's folder.
    pub fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }

    pub fn exists(&self, name: &str) -> bool {
        self.dir.join(name).exists()
    }

    /// The CLI, run in this folder with its own state folder.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vathidb"));
        cmd.args(args)
            .current_dir(&self.dir)
            .env("VATHIDB_STATE_DIR", self.dir.join("state"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// Run with `lines` piped on stdin.
    pub fn run(&self, args: &[&str], lines: &[&str]) -> Output {
        let mut child = self.command(args).stdin(Stdio::piped()).spawn().unwrap();
        let input: String = lines.iter().map(|l| format!("{l}\n")).collect();
        // The CLI may exit before reading stdin, so a closed pipe is fine.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        checked(child.wait_with_output().unwrap())
    }

    /// Run with nothing on stdin, so any secret prompt fails.
    pub fn run_no_stdin(&self, args: &[&str]) -> Output {
        checked(self.command(args).stdin(Stdio::null()).output().unwrap())
    }

    /// A database at `name` holding one record, "from Pooja".
    pub fn db(&self, name: &str) -> String {
        let db = self.path(name);
        let o = self.run(&["put", &db, "from Pooja"], &[PW]);
        assert_eq!(code(&o), 0, "{}", err(&o));
        db
    }

    /// Add a recovery key to `db` and return it.
    pub fn recovery_key(&self, db: &str) -> String {
        let o = self.run(&["recovery-key", db], &[PW]);
        assert_eq!(code(&o), 0, "{}", err(&o));
        out(&o).lines().last().unwrap().to_string()
    }
}

/// Every run must end with an exit code; a panic (101) or signal is always a bug.
fn checked(o: Output) -> Output {
    let c = o.status.code().expect("killed by a signal");
    assert_ne!(c, 101, "panicked: {}", String::from_utf8_lossy(&o.stderr));
    o
}

pub fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

pub fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

pub fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).trim().to_string()
}

/// Exit 2 with the usage text on stderr and nothing on stdout.
pub fn assert_usage(o: &Output) {
    assert_eq!(code(o), USAGE, "stdout: {} stderr: {}", out(o), err(o));
    assert!(err(o).contains("usage: vathidb"), "{}", err(o));
    assert!(out(o).is_empty(), "{}", out(o));
}

/// Exit 1 with an `error:` line on stderr that mentions `needle`.
pub fn assert_failed(o: &Output, needle: &str) {
    assert_eq!(code(o), FAILED, "stdout: {} stderr: {}", out(o), err(o));
    assert!(err(o).starts_with("error: "), "{}", err(o));
    assert!(err(o).contains(needle), "wanted {needle:?} in {:?}", err(o));
}

/// None of `secrets` appears on stdout or stderr.
pub fn assert_no_secret(o: &Output, secrets: &[&str]) {
    let all = format!("{}{}", out(o), err(o));
    for s in secrets {
        assert!(!all.contains(s), "secret {s:?} was echoed: {all}");
    }
}
