//! Records whose cipher label hides another field, extra fields in old files, renewals and
//! keyrings left beside the database, and two databases with one name in a backup folder.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::log::edit_entries;
use common::{PASSWORD, open, tmp};
use sha2::{Digest, Sha256};
use vathidb::signing::{Identity, Level};
use vathidb::store::{audit_file, database_salt};
use vathidb::workers::{Backup, Health, Worker};

fn python_refuses(path: &Path) -> bool {
    let out = Command::new("python3")
        .arg("tools/verify/vathidb_verify.py")
        .arg(path)
        .output();
    out.map(|o| !o.status.success()).unwrap_or(true)
}

#[test]
fn a_time_moved_into_the_cipher_label_is_refused_by_every_check() {
    let path = tmp("cipher-time");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    drop(s);
    edit_entries(&path, |entries| {
        for e in entries.iter_mut().filter(|e| e["type"] == "record") {
            let label = format!("{}|time={}", e["cipher"].as_str().unwrap(), e["time"]);
            e["cipher"] = label.into();
            e["time"] = serde_json::Value::Null;
        }
    });
    assert!(audit_file(&path).is_err());
    assert!(open(&path, PASSWORD).is_err());
    assert!(python_refuses(&path));
}

#[test]
fn a_field_added_to_a_version_2_record_is_refused_at_first_open() {
    let path = tmp("v2-extra-field");
    let text = fs::read_to_string("tests/fixtures/v2.json").unwrap();
    let changed = text.replacen("\"id\": 0,", "\"id\": 0, \"cipher\": \"x\",", 1);
    assert_ne!(text, changed);
    fs::write(&path, changed).unwrap();
    assert!(audit_file(&path).is_err());
    assert!(open(&path, b"fixture-pw").is_err());
}

#[test]
fn a_renewal_signed_with_another_slh_key_is_refused() {
    let path = tmp("renew-stranger");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    let good = s.renew().unwrap();
    let stranger = Identity::generate().at_level(Level::High);
    let slh_key = hex::encode(stranger.slh_public_key());
    let key_hash = hex::encode(Sha256::digest(slh_key.as_bytes()));
    let db = hex::encode(database_salt(&path).unwrap());
    let msg = format!(
        "vathidb renewal v1|db={db}|count={}|root={}|time={}|slh={key_hash}",
        good.count, good.root, good.time
    );
    let context = b"vathidb renewal v1";
    let forged = serde_json::json!({
        "count": good.count, "root": good.root, "time": good.time, "slh_key": slh_key,
        "ed25519": hex::encode(pooja.sign(msg.as_bytes())),
        "ml_dsa": hex::encode(pooja.sign_pq(msg.as_bytes(), context)),
        "slh": hex::encode(stranger.sign_slh(msg.as_bytes(), context)),
    });
    fs::write(s.renewals_path(), format!("{forged}\n")).unwrap();
    assert!(s.renewals().is_err());
}

#[test]
fn renewals_work_again_after_a_restore_beside_a_newer_renewals_file() {
    let path = tmp("renew-restore");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"Pooja").unwrap();
    s.renew().unwrap();
    let backup = fs::read(&path).unwrap();
    s.put(&pooja, b"Pooja Gosika").unwrap();
    s.renew().unwrap();
    drop(s);
    fs::write(&path, backup).unwrap();
    let mut s = vathidb::Store::options()
        .kdf(vathidb::KdfParams::MINIMUM)
        .accept_older_copy(true)
        .open(&path, PASSWORD)
        .unwrap();
    assert!(
        s.renewals().is_err(),
        "the newer renewal does not fit this copy"
    );
    s.renew().unwrap();
    assert_eq!(s.renewals().unwrap().len(), 2);
    let rejected = fs::read_to_string(s.rejected_path()).unwrap();
    assert_eq!(rejected.lines().count(), 1, "set aside, not deleted");
}

#[test]
fn side_files_left_by_an_earlier_database_at_the_same_path_are_set_aside() {
    let path = tmp("side-files-left");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put_for("pooja", &pooja, b"Pooja Gosika").unwrap();
    s.renew().unwrap();
    let (keyring, renewals) = (path.with_extension("subjects"), s.renewals_path());
    drop(s);
    fs::remove_file(&path).unwrap();
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    let id = s.put_for("gosika", &pooja, b"Gosika").unwrap();
    assert_eq!(*s.get_for("gosika", id).unwrap(), b"Gosika");
    s.renew().unwrap();
    assert_eq!(s.renewals().unwrap().len(), 1);
    let aside = |p: &Path| {
        let mut name = p.as_os_str().to_owned();
        name.push(".rejected");
        fs::metadata(name).is_ok()
    };
    assert!(aside(&renewals));
    assert!(aside(&keyring) || !keyring.exists());
}

#[test]
fn two_databases_with_one_name_in_a_backup_folder_are_reported() {
    let root = tmp("same-name");
    let (one, two, dir) = (root.join("one"), root.join("two"), root.join("backups"));
    for folder in [&one, &two] {
        fs::create_dir_all(folder).unwrap();
        let mut s = open(folder.join("data.db"), PASSWORD).unwrap();
        let pooja = s.owner_identity();
        s.put(&pooja, b"Pooja").unwrap();
    }
    Backup::new(one.join("data.db"), &dir).run().unwrap();
    let err = Backup::new(two.join("data.db"), &dir).run().unwrap_err();
    assert!(
        err.to_string()
            .contains("another database with the same file name"),
        "{err}"
    );
    let health = Health::new(two.join("data.db")).backups(&dir).run();
    assert!(health.is_err_and(|e| e.to_string().contains("same file name")));
}

#[test]
fn search_finds_the_last_word_of_a_hindi_or_arabic_sentence() {
    let path = tmp("search-scripts");
    let mut s = open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.insert(&pooja, "notes", "hi", r#"{"text": "नमस्ते पूजा।"}"#.as_bytes())
        .unwrap();
    s.insert(
        &pooja,
        "notes",
        "ar",
        r#"{"text": "مرحبا، بوجا"}"#.as_bytes(),
    )
    .unwrap();
    s.create_text_index("notes", "text").unwrap();
    assert_eq!(s.search("notes", "text", "पूजा", 5).unwrap()[0].key, "hi");
    assert_eq!(s.search("notes", "text", "مرحبا", 5).unwrap()[0].key, "ar");
}
