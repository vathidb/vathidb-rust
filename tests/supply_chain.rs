//! CI builds, tests and audits exactly the dependency versions in the committed lock files.

use std::fs;

/// Every workflow file and the local check script, as one text.
fn ci_text() -> String {
    let mut text = fs::read_to_string("scripts/check.sh").unwrap();
    for entry in fs::read_dir(".github/workflows").unwrap() {
        text.push_str(&fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    text
}

#[test]
fn ci_builds_only_from_the_committed_lock_file() {
    let text = ci_text();
    let unlocked: Vec<&str> = text
        .lines()
        .map(|l| l.trim().trim_start_matches("- run:").trim())
        .filter(|cmd| cmd.starts_with("cargo clippy") || cmd.starts_with("cargo test"))
        .filter(|cmd| !cmd.contains("--locked"))
        .collect();
    assert!(unlocked.is_empty(), "builds without --locked: {unlocked:?}");
}

#[test]
fn the_fuzz_lock_file_is_committed_and_audited() {
    let ignore = fs::read_to_string(".gitignore").unwrap();
    assert!(!ignore.lines().any(|l| l.trim() == "/fuzz/Cargo.lock"));
    assert!(fs::metadata("fuzz/Cargo.lock").is_ok());
    let text = ci_text();
    assert!(text.contains("cargo audit --deny yanked --file fuzz/Cargo.lock"));
    assert!(text.contains("cargo metadata --locked"));
}

#[test]
fn ci_runs_cargo_deny_as_security_md_says() {
    let policy = fs::read_to_string("SECURITY.md").unwrap();
    assert!(policy.contains("`cargo deny` in CI"));
    assert!(ci_text().contains("cargo deny --locked check"));
    let deny = fs::read_to_string("deny.toml").unwrap();
    assert!(deny.contains("[licenses]"));
}

#[test]
fn the_release_build_holds_no_write_token_and_publishing_builds_nothing() {
    let release = fs::read_to_string(".github/workflows/release.yml").unwrap();
    let (build, publish) = release.split_once("\n  publish:").unwrap();
    assert!(build.contains("scripts/reproduce.sh"));
    assert!(build.contains("persist-credentials: false"));
    assert!(
        !build.contains(": write"),
        "the build job holds a write permission"
    );
    assert!(publish.contains("id-token: write"));
    for step in ["cargo", "actions/checkout", "reproduce.sh"] {
        assert!(!publish.contains(step), "the publish job runs {step}");
    }
}

#[test]
fn every_dependency_is_listed_with_a_reason() {
    let manifest = fs::read_to_string("Cargo.toml").unwrap();
    let listed = fs::read_to_string("docs/DEPENDENCIES.md").unwrap();
    let section = |name: &str| {
        let start = manifest.find(name).unwrap() + name.len();
        let rest = &manifest[start..];
        rest[..rest.find("\n[").unwrap_or(rest.len())].to_owned()
    };
    let deps = section("[dependencies]") + &section("[target.'cfg(unix)'.dependencies]");
    for line in deps
        .lines()
        .filter(|l| !l.starts_with('#') && l.contains('='))
    {
        let name = line.split('=').next().unwrap().trim();
        assert!(
            listed.contains(&format!("`{name}`")),
            "{name} is not in docs/DEPENDENCIES.md"
        );
    }
}

/// Versions of every crate in a lock file, by name.
fn locked(path: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let text = fs::read_to_string(path).unwrap();
    let mut out = std::collections::BTreeMap::<String, Vec<String>>::new();
    for block in text.split("[[package]]").skip(1) {
        let field = |key: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .map(|v| v.trim_matches('"').to_owned())
        };
        if let (Some(name), Some(version)) = (field("name = "), field("version = ")) {
            out.entry(name).or_default().push(version);
        }
    }
    out
}

#[test]
fn the_fuzz_lock_uses_only_shipped_versions() {
    let (main, fuzz) = (locked("Cargo.lock"), locked("fuzz/Cargo.lock"));
    let differ: Vec<&String> = fuzz
        .iter()
        .filter(|(name, v)| {
            main.get(*name)
                .is_some_and(|m| v.iter().any(|x| !m.contains(x)))
        })
        .map(|(name, _)| name)
        .collect();
    assert!(
        differ.is_empty(),
        "fuzzed at other versions than shipped: {differ:?}"
    );
}

#[test]
fn dependabot_covers_every_lock_file() {
    let text = fs::read_to_string(".github/dependabot.yml").unwrap();
    for (ecosystem, dir) in [("cargo", "/"), ("cargo", "/fuzz"), ("npm", "/")] {
        let found = text
            .split("- package-ecosystem: ")
            .any(|b| b.starts_with(ecosystem) && b.contains(&format!("directory: {dir}\n")));
        assert!(found, "no {ecosystem} updates for {dir}");
    }
}

#[test]
fn the_audit_also_runs_daily() {
    let audit = fs::read_to_string(".github/workflows/audit.yml").unwrap();
    assert!(audit.contains("schedule:") && audit.contains("cargo audit --deny yanked"));
}

#[test]
fn a_release_is_checked_first_and_attests_every_file() {
    let release = fs::read_to_string(".github/workflows/release.yml").unwrap();
    for step in [
        "git merge-base --is-ancestor",
        "cargo audit --deny yanked",
        "cargo deny --locked check",
        "cargo test --locked",
        "needs: checks",
        "subject-path: dist/*",
    ] {
        assert!(release.contains(step), "release lacks {step}");
    }
}
