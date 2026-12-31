//! Edges of the public API: repair through a link, signer levels, output names, misuse.
mod common;
use common::{PASSWORD, open, tmp};
use vathidb::signing::{Identity, Level};
use vathidb::{KdfParams, Store};

fn opts() -> vathidb::OpenOptions {
    Store::options().kdf(KdfParams::MINIMUM)
}

#[test]
fn probe_empty_file() {
    let p = tmp("apie-empty");
    std::fs::write(&p, b"").unwrap();
    let r = open(&p, PASSWORD).map(|_| ());
    println!("empty file: {:?}", r.err());
    let r = Store::options()
        .kdf(KdfParams::MINIMUM)
        .open(std::env::temp_dir(), PASSWORD)
        .map(|_| ());
    println!("dir: {:?}", r.err());
}

#[test]
fn probe_recovery_missing() {
    let p = tmp("apie-rec");
    let k = vathidb::RecoveryKey::generate();
    let r = opts().open_with_recovery_key(&p, &k).map(|_| ());
    println!("recovery on missing: {:?}", r.err());
}

#[test]
fn probe_level_combo() {
    let p = tmp("apie-level");
    let mut s = opts()
        .level(Level::Standard)
        .min_level(Level::High)
        .open(&p, PASSWORD)
        .unwrap();
    let me = s.owner_identity();
    println!("owner level {:?}", me.level());
    println!("put: {:?}", s.put(&me, b"x"));
    drop(s);
    let r = opts().min_level(Level::High).open(&p, PASSWORD).map(|_| ());
    println!("reopen: {:?}", r.err());
}

#[test]
fn probe_generated_signer_level() {
    let p = tmp("apie-gen");
    let mut s = open(&p, PASSWORD).unwrap();
    let pooja = Identity::from_bytes(&[7; 32]);
    s.trust(&pooja.public()).unwrap();
    let id = s.put(&pooja, b"from Pooja").unwrap();
    println!(
        "record {id}: owner level {:?}, Pooja level {:?}",
        s.signer_level(&s.owner_identity().public_key()),
        s.signer_level(&pooja.public_key())
    );
}

fn people(name: &str) -> (std::path::PathBuf, Store) {
    let p = tmp(name);
    let mut s = open(&p, PASSWORD).unwrap();
    let me = s.owner_identity();
    s.insert(
        &me,
        "people",
        "pooja",
        br#"{"name":"Pooja","city":{"name":"Hyderabad"},"count":7}"#,
    )
    .unwrap();
    s.insert(
        &me,
        "people",
        "gosika",
        br#"{"name":"Pooja Gosika","city":{"name":"Pune"},"count":9}"#,
    )
    .unwrap();
    (p, s)
}

#[test]
fn probe_builder_output_names() {
    use vathidb::query::{Aggregate, Func, Query};
    let (_p, s) = people("apie-names");
    let q = Query::new("people")
        .group_by(&["count"])
        .aggregate(Aggregate::new(Func::Count, None));
    println!("builder: {:?}", s.find(&q).map(common::docs));
    for sql in [
        "SELECT city.name, COUNT(*) AS city FROM people GROUP BY city.name",
        "SELECT city, city.name FROM people GROUP BY city, city.name",
        "SELECT city.name, city FROM people GROUP BY city.name, city",
    ] {
        println!("{sql}: {:?}", s.sql(sql).map(common::docs));
    }
}

#[test]
fn probe_new_store_file() {
    let p = tmp("apie-new");
    let s = open(&p, PASSWORD).unwrap();
    let salt = s.salt().to_vec();
    drop(s);
    println!("file after open+drop: {}", p.exists());
    let s = open(&p, b"another-Strong-pass-word-93").unwrap();
    println!(
        "same salt after reopen with other password: {}",
        s.salt() == salt.as_slice()
    );
}

#[test]
fn repair_through_a_link_repairs_the_real_database() {
    let dir = tmp("apie-repair-link");
    std::fs::create_dir_all(&dir).unwrap();
    let real = dir.join("real.db");
    let link = dir.join("link.db");
    let mut s = open(&real, PASSWORD).unwrap();
    let me = s.owner_identity();
    for i in 0..4 {
        s.put(&me, format!("from Pooja {i}").as_bytes()).unwrap();
    }
    drop(s);
    let mut bytes = std::fs::read(&real).unwrap();
    let at = bytes.len() * 3 / 4;
    bytes[at] ^= 0x40;
    std::fs::write(&real, &bytes).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let r = vathidb::store::repair(&link);
    println!(
        "repair: {:?}",
        r.as_ref()
            .map(|o| o.as_ref().map(|x| (x.kept, x.dropped)))
            .map_err(|e| e.to_string())
    );
    let link_is_link = std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink();
    let real_opens = open(&real, PASSWORD)
        .map(|s| s.len())
        .map_err(|e| e.to_string());
    println!("link still a link: {link_is_link}; real file opens: {real_opens:?}");
    assert!(
        link_is_link && real_opens.is_ok(),
        "repair replaced the link with a copy and left the real database damaged"
    );
}

#[test]
fn probe_misuse_errors() {
    let p = tmp("apie-misuse");
    let mut s = open(&p, PASSWORD).unwrap();
    let me = s.owner_identity();
    let plain = s.put(&me, b"plain from Pooja").unwrap();
    let other = s.put_for("gosika", &me, b"for gosika").unwrap();
    let mine = s.put_for("Pooja", &me, b"for Pooja").unwrap();
    println!(
        "get_for(Pooja, plain record): {:?}",
        s.get_for("Pooja", plain)
            .map(|_| ())
            .map_err(|e| e.to_string())
    );
    println!(
        "get_for(Pooja, gosika's record): {:?}",
        s.get_for("Pooja", other)
            .map(|_| ())
            .map_err(|e| e.to_string())
    );
    println!(
        "get(Pooja's subject record): {:?}",
        s.get(mine).map(|v| v.len())
    );
    println!("verify after: {:?}", s.verify().map_err(|e| e.to_string()));
    let n = s.len() as u64;
    println!(
        "as_of(n+5): {:?}",
        s.as_of(n + 5).map(|_| ()).map_err(|e| e.to_string())
    );
    println!(
        "prove_append_only(n+5): {:?}",
        s.prove_append_only(n + 5)
            .map(|_| ())
            .map_err(|e| e.to_string())
    );
}

#[test]
fn the_owner_signs_at_ml_dsa_87_and_other_signers_at_their_keys_level() {
    let p = tmp("apie-level-claim");
    let mut s = open(&p, PASSWORD).unwrap();
    // The documented way to make a signer that can be kept: 32 bytes and `from_bytes`.
    let pooja = Identity::from_bytes(&[7; 32]);
    s.trust(&pooja.public()).unwrap();
    let id = s.put(&pooja, b"from Pooja").unwrap();
    let level = s.signer_level(&pooja.public_key());
    assert_eq!(id, 0);
    // As README says: the owner at ML-DSA-87, other signers at the level of their keys.
    assert_eq!(level, Some(Level::Standard));
    assert_eq!(
        s.signer_level(&s.owner_identity().public_key()),
        Some(Level::High)
    );
}

#[test]
fn a_signer_rebuilt_after_an_upgrade_is_told_to_use_at_level() {
    let p = tmp("apie-rebuilt");
    let mut s = open(&p, PASSWORD).unwrap();
    let pooja = Identity::from_bytes(&[8; 32]);
    s.trust(&pooja.public()).unwrap();
    s.upgrade_signer(&pooja.at_level(Level::High)).unwrap();
    drop(s);
    let mut s = open(&p, PASSWORD).unwrap();
    let again = Identity::from_bytes(&[8; 32]);
    let err = s.put(&again, b"from Pooja").unwrap_err().to_string();
    assert!(err.contains("at_level"), "{err}");
    s.put(&again.at_level(Level::High), b"from Pooja").unwrap();
}

#[test]
fn clashing_output_names_are_refused_outside_plain_sql_too() {
    use vathidb::query::{Aggregate, Func, Query};
    let (_p, s) = people("apie-clash");
    let q = Query::new("people")
        .group_by(&["count"])
        .aggregate(Aggregate::new(Func::Count, None));
    let builder = s.find(&q).map(common::docs);
    let dotted = s
        .sql("SELECT city.name, COUNT(*) AS city FROM people GROUP BY city.name")
        .map(common::docs);
    println!("builder: {builder:?}\ndotted: {dotted:?}");
    assert!(
        builder.is_err() && dotted.is_err(),
        "group values 7/9 and Hyderabad/Pune were silently replaced"
    );
}
