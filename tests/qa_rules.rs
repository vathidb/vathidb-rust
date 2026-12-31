//! Review rules point at files that exist, so a moved module keeps its extra review.

use std::fs;
use std::path::Path;

/// Paths under `src/` named in `file` (CODEOWNERS entries or backticked paths) that are missing.
fn missing_src_paths(file: &str) -> Vec<String> {
    let text = fs::read_to_string(file).unwrap();
    let mut missing = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for word in line.split(|c: char| c.is_whitespace() || c == '`' || c == ',') {
            let path = word.trim_start_matches('/');
            if path.starts_with("src/") && !Path::new(path).exists() {
                missing.push(format!("{file}:{}: {path}", i + 1));
            }
        }
    }
    missing
}

#[test]
fn security_review_paths_exist() {
    let mut missing = missing_src_paths(".github/CODEOWNERS");
    missing.extend(missing_src_paths("CONTRIBUTING.md"));
    assert!(missing.is_empty(), "paths that do not exist: {missing:?}");
}

#[test]
fn the_security_report_link_points_at_this_repository() {
    let config = fs::read_to_string(".github/ISSUE_TEMPLATE/config.yml").unwrap();
    let policy = fs::read_to_string("SECURITY.md").unwrap();
    let link = "https://github.com/vathidb/vathidb-rust/security/advisories/new";
    assert!(config.contains(link) && policy.contains(link));
    assert!(policy.contains("## Safe harbor"));
}

/// The text of a source file as the threat model names it, with or without `src/`.
fn source(path: &str) -> Option<String> {
    let inside = Path::new("src").join(path);
    fs::read_to_string(path)
        .or_else(|_| fs::read_to_string(inside))
        .ok()
}

#[test]
fn every_function_the_threat_model_cites_is_in_the_file_it_names() {
    let text = fs::read_to_string("docs/THREAT_MODEL.md").unwrap();
    let mut missing = Vec::new();
    let mut checked = 0;
    let cites = text.split("(`").skip(1).filter_map(|c| c.split(')').next());
    for cite in cites.flat_map(|c| c.split("; ")) {
        let names = cite
            .split(',')
            .map(|n| n.trim().trim_matches('`'))
            .filter(|n| !n.contains(' '));
        let (files, functions): (Vec<&str>, Vec<&str>) = names.partition(|n| n.ends_with(".rs"));
        if files.is_empty() {
            continue;
        }
        let code: Vec<Option<String>> = files.iter().map(|f| source(f)).collect();
        for (file, _) in files.iter().zip(&code).filter(|(_, c)| c.is_none()) {
            missing.push(file.to_string());
        }
        for f in functions {
            checked += 1;
            let name = f.rsplit("::").next().unwrap();
            if !code.iter().flatten().any(|c| c.contains(name)) {
                missing.push(format!("{f} in {files:?}"));
            }
        }
    }
    assert!(checked > 10, "only {checked} citations found");
    assert!(missing.is_empty(), "not found: {missing:?}");
}

/// Every file with one of these extensions under these folders, with its text.
fn sources(folders: &[&str], extensions: &[&str]) -> Vec<(std::path::PathBuf, String)> {
    let mut out = Vec::new();
    let mut folders: Vec<std::path::PathBuf> = folders.iter().map(Into::into).collect();
    while let Some(folder) = folders.pop() {
        let Ok(entries) = fs::read_dir(folder) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path
                .extension()
                .is_some_and(|e| extensions.iter().any(|x| e == *x))
            {
                let text = fs::read_to_string(&path).unwrap();
                out.push((path, text));
            }
        }
    }
    out
}

#[test]
fn plain_comments_are_one_line() {
    let mut found = Vec::new();
    for (path, text) in sources(&["src", "tests", "benches", "examples", "tools"], &["rs"]) {
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        // Doc comments, which start with /// or //!, may need more.
        let plain = |l: &str| l.starts_with("//") && !l.starts_with("///") && !l.starts_with("//!");
        for (i, pair) in lines.windows(2).enumerate() {
            if plain(pair[0]) && plain(pair[1]) {
                found.push(format!("{}:{}", path.display(), i + 1));
            }
        }
    }
    assert!(found.is_empty(), "comments over several lines: {found:?}");
}

#[test]
fn hash_comments_are_one_line() {
    let folders = [".github", "scripts", "tools", "fuzz", "spec", "deny.toml"];
    let mut files = sources(&folders, &["yml", "yaml", "sh", "toml", "py"]);
    for single in ["deny.toml", "Cargo.toml", "rustfmt.toml", "clippy.toml"] {
        if let Ok(text) = fs::read_to_string(single) {
            files.push((single.into(), text));
        }
    }
    let mut found = Vec::new();
    for (path, text) in files {
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let plain = |l: &str| l.starts_with('#') && !l.starts_with("#!");
        for (i, pair) in lines.windows(2).enumerate() {
            if plain(pair[0]) && plain(pair[1]) {
                found.push(format!("{}:{}", path.display(), i + 1));
            }
        }
    }
    assert!(found.is_empty(), "comments over several lines: {found:?}");
}

#[test]
fn no_source_file_is_over_300_lines() {
    let folders = ["src", "tests", "benches", "tools", "fuzz/fuzz_targets"];
    let long: Vec<String> = sources(&folders, &["rs", "py"])
        .into_iter()
        .filter(|(_, text)| text.lines().count() > 300)
        .map(|(path, text)| format!("{} ({} lines)", path.display(), text.lines().count()))
        .collect();
    assert!(long.is_empty(), "split these files: {long:?}");
}
