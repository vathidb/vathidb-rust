//! Arguments and settings the CLI must refuse or report plainly, never with a panic.

use super::harness::*;

#[test]
fn an_argument_that_is_not_text_is_a_usage_error() {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let env = Env::new("arg-not-text");
        let name = std::ffi::OsStr::from_bytes(b"pooja\xff.db");
        let o = env.command(&["get"]).arg(name).arg("0").output().unwrap();
        assert_eq!(code(&o), 2, "{}", err(&o));
        assert!(err(&o).contains("not valid text"), "{}", err(&o));
    }
}

#[test]
fn commands_with_wrong_arguments_say_what_is_wrong() {
    let env = Env::new("arg-wrong");
    let db = env.db("db.json");
    for (args, says) in [
        (vec!["checkpoint", &db, "extra"], "checkpoint takes 0"),
        (vec!["renew", &db, "extra"], "renew takes 0"),
        (
            vec!["check-log", "logs"],
            "needs the database's verifier key",
        ),
        (
            vec!["witness-key", "a", "b"],
            "takes only the anchor folder",
        ),
        (
            vec!["witness-vkey", "a", "b"],
            "takes only the anchor folder",
        ),
        (vec!["repair", &db, "extra"], "takes only the database"),
    ] {
        let o = env.run(&args, &[PW]);
        assert_usage(&o);
        assert!(err(&o).contains(says), "{args:?}: {}", err(&o));
        assert!(!err(&o).contains("unknown command"), "{}", err(&o));
    }
    for cmd in ["check-log", "witness-vkey"] {
        let o = env.run_no_stdin(&["--key-file", "nofile", cmd, "logs", "key"]);
        assert_usage(&o);
        assert!(err(&o).contains("does not use --key-file"), "{}", err(&o));
    }
}

#[test]
fn a_query_with_no_rows_prints_nothing() {
    let env = Env::new("arg-no-rows");
    let db = env.db("db.json");
    let o = env.run(
        &["insert", &db, "people", "pooja", r#"{"city": "Hyderabad"}"#],
        &[PW],
    );
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = env.run(&["find", &db, "people", "city=Chennai"], &[PW]);
    assert_eq!((code(&o), out(&o)), (0, String::new()));
    assert!(o.stdout.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn a_result_that_cannot_be_printed_says_why_and_that_the_change_is_kept() {
    let env = Env::new("arg-full");
    let db = env.db("db.json");
    let full = std::fs::File::create("/dev/full").unwrap();
    let mut cmd = env.command(&["put", &db, "from Gosika"]);
    cmd.stdout(full).stdin(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    use std::io::Write;
    writeln!(child.stdin.take().unwrap(), "{PW}").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), 1);
    assert!(
        err(&o).contains("could not print the result"),
        "{}",
        err(&o)
    );
    assert!(err(&o).contains("change it made is saved"), "{}", err(&o));
    let o = env.run(&["get", &db, "1"], &[PW]);
    assert_eq!(out(&o), "from Gosika");
}

#[test]
fn witness_settings_that_cannot_be_right_are_refused() {
    let env = Env::new("arg-witness");
    let db = env.db("db.json");
    let with = |vars: &[(&str, &str)]| {
        let mut cmd = env.command(&["get", &db, "0"]);
        cmd.envs(vars.iter().copied())
            .stdin(std::process::Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        use std::io::Write;
        let _ = writeln!(child.stdin.take().unwrap(), "{PW}");
        child.wait_with_output().unwrap()
    };
    let o = with(&[("VATHIDB_WITNESS", "127.0.0.1:9,127.0.0.1:9,127.0.0.1:9")]);
    assert_usage(&o);
    assert!(err(&o).contains("lists a witness twice"), "{}", err(&o));
    for quorum in ["2", "junk"] {
        let o = with(&[
            ("VATHIDB_WITNESS", "127.0.0.1:9"),
            ("VATHIDB_WITNESS_QUORUM", quorum),
        ]);
        assert_ne!(code(&o), 0, "quorum {quorum} with one witness was accepted");
    }
}
