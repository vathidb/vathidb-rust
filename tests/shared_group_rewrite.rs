//! A group member can add to a database another user owns, but a rewrite (a password change) is
//! refused, so the file never passes to the member or to the member's own group.
#![cfg(unix)]

use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASSWORD: &str = "correct horse battery staple for Pooja";

/// Run the CLI as `uid` (in group 3000) with `input` on stdin; None where users can't be switched.
fn run_as(dir: &Path, uid: u32, args: &[&str], input: &str) -> Option<(bool, String)> {
    use std::io::Write;
    let state = dir.join(format!("state{uid}"));
    std::fs::create_dir_all(&state).ok()?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o777)).ok()?;
    let mut child = Command::new("setpriv")
        .args([
            format!("--reuid={uid}"),
            format!("--regid={uid}"),
            "--groups=3000".into(),
        ])
        .arg(dir.join("vathidb"))
        .args(args)
        .env("VATHIDB_STATE_DIR", &state)
        .env("HOME", &state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(input.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    Some((out.status.success(), text))
}

fn folder() -> Option<PathBuf> {
    let root = std::fs::metadata("/proc/self").ok()?.uid() == 0;
    let has_setpriv = Command::new("setpriv").arg("--version").output().is_ok();
    if !root || !has_setpriv {
        return None;
    }
    let dir = std::env::temp_dir().join(format!("vathidb-group-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("shared")).ok()?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).ok()?;
    chown(dir.join("shared"), None, Some(3000)).ok()?;
    std::fs::set_permissions(dir.join("shared"), std::fs::Permissions::from_mode(0o770)).ok()?;
    std::fs::copy(env!("CARGO_BIN_EXE_vathidb"), dir.join("vathidb")).ok()?;
    std::fs::set_permissions(dir.join("vathidb"), std::fs::Permissions::from_mode(0o755)).ok()?;
    Some(dir)
}

#[test]
fn a_group_members_rewrite_never_takes_the_database_from_its_owner() {
    let Some(dir) = folder() else { return };
    let db = dir.join("shared/db");
    let db_arg = db.to_str().unwrap();
    let line = format!("{PASSWORD}\n");
    let Some((ok, out)) = run_as(&dir, 2001, &["put", db_arg, "Pooja"], &line) else {
        return;
    };
    assert!(ok, "{out}");
    chown(&db, None, Some(3000)).unwrap();
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o660)).unwrap();
    let (ok, out) = run_as(&dir, 2002, &["put", db_arg, "Gosika"], &line).unwrap();
    assert!(ok, "{out}");
    let new = "another long passphrase for gosika\n";
    let (ok, out) = run_as(
        &dir,
        2002,
        &["passwd", db_arg],
        &format!("{line}{new}{new}"),
    )
    .unwrap();
    assert!(!ok && out.contains("belongs to user 2001"), "{out}");
    let meta = std::fs::metadata(&db).unwrap();
    assert_eq!(
        (meta.uid(), meta.gid(), meta.mode() & 0o777),
        (2001, 3000, 0o660)
    );
    let (ok, out) = run_as(&dir, 2001, &["get", db_arg, "1"], &line).unwrap();
    assert!(ok && out.contains("Gosika"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}
