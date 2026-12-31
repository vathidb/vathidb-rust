//! A proof can't be passed off at another index or size.

mod common;

use common::{PASSWORD, open, tmp};
use vathidb::merkle::{InclusionProof, verify_inclusion};

fn store_with(name: &str, n: usize) -> vathidb::Store {
    let mut s = open(tmp(name), PASSWORD).unwrap();
    let pooja = s.owner_identity();
    for i in 0..n {
        s.put(&pooja, format!("Pooja {i}").as_bytes()).unwrap();
    }
    s
}

#[test]
fn an_inclusion_proof_does_not_verify_at_another_index_and_size() {
    let s = store_with("qa-proof-index", 5);
    let (root, hash) = (s.merkle_root(), s.record_hash(4).unwrap());
    let proof = s.prove_record(4).unwrap();
    assert!(verify_inclusion(&hash, &proof, (4, 5), &root));
    let forged = InclusionProof {
        index: 1,
        size: 2,
        path: proof.path,
    };
    assert!(!verify_inclusion(&hash, &forged, (4, 5), &root));
    assert!(!verify_inclusion(&hash, &forged, (1, 5), &root));
}
