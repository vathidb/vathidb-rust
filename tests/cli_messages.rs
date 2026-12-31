//! CLI messages: printing failures, long secrets, misplaced options and witness settings.

use std::io::Write;
use std::process::{Command, Output, Stdio};

const PW: &str = "Tq8-vexed-Lunar-orbit-51";

struct Env {
    dir: std::path::PathBuf,
}

impl Env {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("vathidb-cli-msg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Env { dir }
    }
    fn path(&self, n: &str) -> String {
        self.dir.join(n).to_str().unwrap().to_string()
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_vathidb"));
        c.args(args)
            .current_dir(&self.dir)
            .env("VATHIDB_STATE_DIR", self.dir.join("state"))
            .env_remove("VATHIDB_WITNESS")
            .env_remove("VATHIDB_TRUST")
            .env_remove("VATHIDB_WITNESS_QUORUM");
        c
    }
    fn run_raw(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(input);
        child.wait_with_output().unwrap()
    }
    fn run(&self, args: &[&str], lines: &[&str]) -> Output {
        let input: String = lines.iter().map(|l| format!("{l}\n")).collect();
        self.run_raw(args, input.as_bytes())
    }
    /// Run with stdout closed before anything is written (a reader that went away).
    fn run_closed_stdout(&self, args: &[&str], lines: &[&str]) -> Output {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }
    fn run_full_stdout(&self, args: &[&str]) -> Output {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        self.cmd(args)
            .stdin(Stdio::null())
            .stdout(full)
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).trim().to_string()
}
fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

#[test]
fn recovery_key_nobody_saw_is_a_failure_with_a_key_file() {
    let e = Env::new("rk-kf");
    let db = e.path("db");
    let kf = e.path("kf");
    assert_eq!(code(&e.run(&["put", &db, "from Pooja"], &[PW])), 0);
    assert_eq!(code(&e.run(&["use-key-file", &db, &kf], &[PW])), 0);
    let first = e.run(&["--key-file", &kf, "recovery-key", &db], &[PW]);
    let old_key = out(&first).lines().last().unwrap().to_string();
    let lost = e.run_closed_stdout(&["--key-file", &kf, "recovery-key", &db], &[PW]);
    let old_opens = e.run(
        &["--key-file", &kf, "recover", &db],
        &[&old_key, "Mossy-kettle-Draft-97-quill"],
    );
    println!(
        "old recovery key after the lost run: exit {}, {}",
        code(&old_opens),
        err(&old_opens)
    );
    assert_ne!(
        code(&lost),
        0,
        "exit {}, stderr {:?}: the new key was never shown and the old one no longer opens it",
        code(&lost),
        err(&lost)
    );
}

#[test]
fn member_key_refuses_key_options() {
    let e = Env::new("mk-flags");
    for flag in ["--key-file", "--key-command", "--member-key"] {
        let target = e.path(&format!("mk{}", flag.len()));
        let o = e.run(&[flag, "whatever", "member-key", &target], &[]);
        assert_eq!(
            code(&o),
            2,
            "{flag} member-key: exit {}, {}",
            code(&o),
            err(&o)
        );
    }
}

#[test]
fn key_check_refuses_a_member_key() {
    let e = Env::new("kc-member");
    let db = e.path("db");
    assert_eq!(code(&e.run(&["put", &db, "from Pooja"], &[PW])), 0);
    let o = e.run(&["--member-key", "gosika.key", "key-check", &db], &[]);
    assert_eq!(code(&o), 2, "exit {}, stderr {:?}", code(&o), err(&o));
}

#[test]
fn help_and_version_say_why_they_failed_to_print() {
    let e = Env::new("help-full");
    for a in ["--help", "--version"] {
        let o = e.run_full_stdout(&[a]);
        assert!(
            !err(&o).is_empty(),
            "{a} to a full disk: exit {}, no message",
            code(&o)
        );
    }
}

#[test]
fn watch_with_a_failing_stdout_is_not_a_success() {
    let e = Env::new("watch-full");
    let db = e.path("db");
    assert_eq!(code(&e.run(&["put", &db, "from Pooja"], &[PW])), 0);
    let o = e.run_full_stdout(&["watch", &db, "1"]);
    assert_ne!(
        code(&o),
        0,
        "watch to a full disk: exit 0, stderr {:?}",
        err(&o)
    );
}

#[test]
fn a_4096_byte_secret_reads_back_with_its_newline() {
    let e = Env::new("long-pw");
    let db = e.path("db");
    let pw: String = (0..4096)
        .map(|i| b"Pooja-Gosika-73"[i % 15] as char)
        .collect();
    let made = e.run_raw(&["put", &db, "from Pooja"], pw.as_bytes());
    assert_eq!(code(&made), 0, "{}", err(&made));
    let read = e.run_raw(&["get", &db, "0"], format!("{pw}\n").as_bytes());
    assert_eq!(
        code(&read),
        0,
        "made with this password, refused with a newline: {}",
        err(&read)
    );
}

#[test]
fn help_after_a_command_is_not_a_file_name() {
    let e = Env::new("cmd-help");
    let o = e.run(&["verify", "--help"], &[]);
    assert_eq!(code(&o), 2, "verify --help: exit {}, {}", code(&o), err(&o));
    let o = e.run(&["put", "--help", "from Pooja"], &[PW]);
    assert!(
        !e.dir.join("--help").exists(),
        "put --help made a database named --help: exit {}, {} {}",
        code(&o),
        out(&o),
        err(&o)
    );
}

#[test]
fn a_witness_quorum_without_witnesses_is_not_ignored() {
    let e = Env::new("quorum-alone");
    let db = e.path("db");
    assert_eq!(code(&e.run(&["put", &db, "from Pooja"], &[PW])), 0);
    let o = e
        .cmd(&["get", &db, "0"])
        .env("VATHIDB_WITNESS_QUORUM", "2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map(|mut c| {
            let _ = c
                .stdin
                .take()
                .unwrap()
                .write_all(format!("{PW}\n").as_bytes());
            c.wait_with_output().unwrap()
        })
        .unwrap();
    assert_ne!(
        code(&o),
        0,
        "VATHIDB_WITNESS_QUORUM=2 with no witness: exit 0, {}",
        out(&o)
    );
}

#[test]
fn text_after_text_flag_is_stored_as_written() {
    let e = Env::new("text-flag");
    let db = e.path("db");
    let o = e.run(&["put", &db, "--text=--file=/etc/hostname"], &[PW, PW]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = e.run(&["get", &db, "0"], &[PW]);
    assert_eq!(out(&o).trim(), "--file=/etc/hostname");
}
