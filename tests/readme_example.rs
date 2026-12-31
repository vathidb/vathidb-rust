//! The library example in README.md compiles and runs.

mod common;

use vathidb::Store;
use vathidb::merkle::verify_inclusion;

#[test]
fn the_readme_library_example_works() -> Result<(), vathidb::VathiDbError> {
    let path = common::tmp("readme-example");
    let mut db = Store::open(&path, b"four random words, kept secret")?;
    let pooja = db.owner_identity();
    db.insert(&pooja, "people", "pooja", br#"{"name":"Pooja Gosika"}"#)?;
    let doc = db.get_doc("people", "pooja")?;
    assert_eq!(*doc, br#"{"name":"Pooja Gosika"}"#);
    let proof = db.prove_record(0)?;
    assert!(verify_inclusion(
        &db.record_hash(0)?,
        &proof,
        (0, db.len() as u64),
        &db.merkle_root()
    ));
    Ok(())
}
