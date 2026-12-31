//! CI runs only pinned actions, tools and compilers, so the same commit always runs the same checks.

use std::fs;

#[test]
fn every_ci_action_is_pinned_to_a_commit() {
    let mut loose = Vec::new();
    for entry in fs::read_dir(".github/workflows").unwrap() {
        let path = entry.unwrap().path();
        for (i, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
            let Some((_, used)) = line.split_once("uses:") else {
                continue;
            };
            let used = used.split('#').next().unwrap().trim();
            let hash = used.rsplit_once('@').map_or("", |(_, h)| h);
            let pinned = hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit());
            if !pinned {
                loose.push(format!("{}:{}: {used}", path.display(), i + 1));
            }
        }
    }
    assert!(loose.is_empty(), "not pinned to a commit: {loose:?}");
}

/// The values of `key: value` in every workflow, whether on their own line or in braces.
fn values_of(key: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(".github/workflows").unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        for (_, rest) in text
            .lines()
            .filter_map(|l| l.split_once(&format!("{key}: ")))
        {
            let value = match rest.strip_prefix('"') {
                Some(quoted) => quoted.split('"').next(),
                None => rest.split([',', ' ', '}']).next(),
            };
            found.push(value.unwrap().to_string());
        }
    }
    assert!(!found.is_empty(), "no {key} in the workflows");
    found
}

#[test]
fn ci_tools_and_compilers_have_fixed_versions() {
    let tools = values_of("tool").join(",");
    let loose: Vec<&str> = tools.split(',').filter(|t| !t.contains('@')).collect();
    assert!(loose.is_empty(), "no version: {loose:?}");
    let loose: Vec<String> = values_of("toolchain")
        .into_iter()
        .filter(|t| !t.contains(|c: char| c.is_ascii_digit()))
        .collect();
    assert!(loose.is_empty(), "no version: {loose:?}");
}

#[test]
fn every_toolchain_step_names_its_version() {
    for entry in fs::read_dir(".github/workflows").unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        let steps = text.matches("uses: dtolnay/rust-toolchain@").count();
        assert_eq!(steps, text.matches("toolchain: ").count(), "{text}");
    }
}

#[test]
fn ci_builds_with_the_minimum_rust_version_the_manifest_declares() {
    let manifest = fs::read_to_string("Cargo.toml").unwrap();
    let line = manifest.lines().find(|l| l.starts_with("rust-version"));
    let minimum = line.unwrap().split('"').nth(1).unwrap();
    assert!(values_of("toolchain").iter().any(|v| v == minimum));
}
