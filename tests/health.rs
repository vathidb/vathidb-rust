//! Health monitor: permissions, leftover temp files, size limits and backup freshness.

mod common;

use std::fs;
use std::time::Duration;

use common::{PASSWORD, tmp, two_records};
use vathidb::workers::{Backup, Health, Worker};

fn problem(h: &mut Health) -> String {
    h.run().unwrap_err().to_string()
}

#[test]
fn a_healthy_database_reports_its_size_and_growth() {
    let path = two_records("hl-ok");
    let mut h = Health::new(&path);
    assert!(h.run().unwrap().ends_with("(+0), private"));
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja").unwrap();
    assert!(!h.run().unwrap().contains("(+0)"));
}

#[test]
fn a_leftover_temp_file_and_size_limit_are_reported() {
    let path = two_records("hl-temp");
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".vathidb-tmp");
    std::fs::write(&tmp_name, b"half").unwrap();
    let mut h = Health::new(&path).max_bytes(10);
    let msg = problem(&mut h);
    assert!(msg.contains("leftover temp file") && msg.contains("byte limit"));
}

#[cfg(unix)]
#[test]
fn a_file_others_can_read_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let path = two_records("hl-mode");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(problem(&mut Health::new(&path)).contains("mode 644"));
}

#[test]
fn a_missing_or_stale_backup_is_reported() {
    let path = two_records("hl-backup");
    let dir = tmp("hl-backup-dir");
    let mut h = Health::new(&path).backups(&dir);
    assert!(problem(&mut h).contains("no backups yet"));
    std::thread::sleep(std::time::Duration::from_millis(20));
    Backup::new(&path, &dir).run().unwrap();
    assert!(h.run().is_ok());
    std::thread::sleep(std::time::Duration::from_millis(20));
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"newer").unwrap();
    assert!(problem(&mut h).contains("older than the database"));
}

#[test]
fn health_rejects_a_folder_and_an_empty_file() {
    let dir = tmp("qm-hl-odd");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let empty = dir.join("pooja.vathidb");
    fs::write(&empty, b"").unwrap();
    // Private, so the only problem left is what the file is.
    private(&empty, 0o600);
    private(&dir, 0o700);
    assert!(problem(&mut Health::new(&empty)).contains("too short to be a database"));
    assert!(problem(&mut Health::new(&dir)).contains("not a regular file"));
}

fn private(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn health_ignores_other_databases_backups() {
    let dir = tmp("qa-hl-shared");
    let pooja = two_records("qa-hl-pooja");
    let gosika = two_records("qa-hl-gosika");
    std::thread::sleep(Duration::from_millis(20));
    Backup::new(&gosika, &dir).run().unwrap();
    let result = Health::new(&pooja).backups(&dir).run();
    assert!(
        result.is_err(),
        "no backup of this database exists: {result:?}"
    );
}
