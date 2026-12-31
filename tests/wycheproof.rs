//! Wycheproof edge-case vectors: every valid signature verifies, every invalid one is refused.

use serde_json::Value;
use vathidb::signing::{self, pq};

fn load(name: &str) -> Value {
    let path = format!(
        "{}/tests/vectors/wycheproof/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap()
}

/// Each test with its group, the expected result and its id.
fn tests(file: &Value) -> impl Iterator<Item = (&Value, &Value, &str, u64)> {
    file["testGroups"].as_array().unwrap().iter().flat_map(|g| {
        g["tests"].as_array().unwrap().iter().map(move |t| {
            (
                g,
                t,
                t["result"].as_str().unwrap(),
                t["tcId"].as_u64().unwrap(),
            )
        })
    })
}

#[test]
fn ed25519_vectors() {
    let file = load("ed25519_test.json");
    let mut checked = 0;
    for (g, t, result, id) in tests(&file) {
        let pk: [u8; 32] = unhex(&g["publicKey"]["pk"]).try_into().unwrap();
        let ok = <[u8; 64]>::try_from(unhex(&t["sig"]))
            .is_ok_and(|sig| signing::verify(&pk, &unhex(&t["msg"]), &sig));
        match result {
            "valid" => assert!(ok, "valid Ed25519 vector {id} refused"),
            "invalid" => assert!(!ok, "invalid Ed25519 vector {id} accepted"),
            // "acceptable" cases may go either way; strict verification refuses most of them.
            _ => continue,
        }
        checked += 1;
    }
    assert_eq!(checked, 181, "valid and invalid Ed25519 vectors checked");
}

#[test]
fn ml_dsa_65_verify_vectors() {
    let file = load("mldsa_65_verify_test.json");
    let mut checked = 0;
    for (g, t, result, id) in tests(&file) {
        let ok = pq::verify(
            &unhex(&g["publicKey"]),
            &unhex(&t["msg"]),
            &unhex(&t["sig"]),
            &unhex(&t["ctx"]),
        );
        assert_eq!(
            ok,
            result == "valid",
            "ML-DSA-65 verify vector {id} ({result})"
        );
        checked += 1;
    }
    assert_eq!(checked, 210);
}

#[test]
fn ml_dsa_65_keys_from_seed_and_their_signatures() {
    let file = load("mldsa_65_sign_seed_test.json");
    let mut checked = 0;
    for (g, t, result, id) in tests(&file) {
        let Ok(seed) = <[u8; 32]>::try_from(unhex(&g["privateSeed"])) else {
            assert_eq!(result, "invalid", "vector {id}: a seed of the wrong length");
            continue;
        };
        let pk = pq::PqKey::from_seed(&seed).public_key();
        assert_eq!(pk, unhex(&g["publicKey"]), "vector {id}: key from seed");
        // Vectors given only as mu test the inside of signing, which vathidb does not expose.
        if t.get("msg").is_none() {
            continue;
        }
        let ok = pq::verify(&pk, &unhex(&t["msg"]), &unhex(&t["sig"]), &unhex(&t["ctx"]));
        assert_eq!(
            ok,
            result == "valid",
            "ML-DSA-65 sign vector {id} ({result})"
        );
        checked += 1;
    }
    assert!(
        checked > 80,
        "only {checked} ML-DSA-65 sign vectors checked"
    );
}
