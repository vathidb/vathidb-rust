//! Public documents name what the code does now: format version, fuzz targets, side files and
//! the sections other documents point to.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn the_threat_model_names_the_current_format_version() {
    let text = read("docs/THREAT_MODEL.md");
    let version = vathidb::store::FORMAT_VERSION;
    assert!(text.contains(&format!("format version {version}")));
    assert!(text.contains(&format!("versions above {version} are refused")));
}

#[test]
fn contributing_lists_every_fuzz_target() {
    let text = read("CONTRIBUTING.md");
    let missing: Vec<String> = fs::read_dir("fuzz/fuzz_targets")
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter_map(|p| Some(p.file_stem()?.to_string_lossy().into_owned()))
        .filter(|t| !text.contains(&format!("`{t}`")))
        .collect();
    assert!(missing.is_empty(), "not listed: {missing:?}");
}

#[test]
fn the_threat_model_covers_every_file_beside_the_database() {
    let text = read("docs/THREAT_MODEL.md");
    let missing: Vec<&str> = [".lock", ".subjects", ".renewals", ".vathidb-ckpt"]
        .into_iter()
        .filter(|f| !text.contains(&format!("<database>{f}")))
        .collect();
    assert!(missing.is_empty(), "not in the threat model: {missing:?}");
}

#[test]
fn the_sections_security_md_names_exist() {
    let security = read("SECURITY.md");
    let model = read("docs/THREAT_MODEL.md");
    for name in ["6. Stated limitations", "7. Out of scope"] {
        assert!(
            security.contains(name),
            "SECURITY.md no longer names {name}"
        );
        assert!(model.contains(&format!("## {name}")), "no section {name}");
    }
}
