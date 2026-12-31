//! A failed batch puts back the documents and indexes of the collections it touched.

mod common;

use common::{PASSWORD, open, tmp};
use serde_json::json;
use vathidb::VathiDbError;
use vathidb::query::{Filter, Query};

#[test]
fn a_failed_batch_leaves_documents_and_indexes_as_they_were() {
    let path = tmp("batch-undo");
    let mut s = open(&path, PASSWORD).unwrap();
    let owner = s.owner_identity();
    s.insert(
        &owner,
        "people",
        "pooja",
        br#"{"age":31,"bio":"Pooja writes Rust"}"#,
    )
    .unwrap();
    s.create_index("people", "age").unwrap();
    s.create_text_index("people", "bio").unwrap();
    let failed: Result<(), VathiDbError> = s.batch(|b| {
        b.update(&owner, "people", "pooja", br#"{"age":40,"bio":"Gosika"}"#)?;
        b.insert(&owner, "people", "gosika", br#"{"age":31,"bio":"Gosika"}"#)?;
        b.insert(&owner, "orders", "1", br#"{"age":31}"#)?;
        Err(VathiDbError::InvalidQuery("stop here".into()))
    });
    assert!(failed.is_err());
    let at_31 = Query::new("people").filter(Filter::Eq("age".into(), json!(31)));
    let rows = s.find(&at_31).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].key, "pooja");
    assert_eq!(s.search("people", "bio", "rust", 10).unwrap().len(), 1);
    assert!(s.search("people", "bio", "gosika", 10).unwrap().is_empty());
    assert!(s.collections().iter().all(|c| c != "orders"));
}
