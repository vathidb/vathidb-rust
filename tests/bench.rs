//! The benchmark binary runs and prints a well-formed CSV report.

use std::process::Command;

#[test]
fn the_quick_benchmark_prints_a_csv_report() {
    let out = Command::new(env!("CARGO_BIN_EXE_vathidb-bench"))
        .args(["--quick", "--records", "5"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("# build: "));
    let rows: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert!(rows[0].starts_with("group,name,bytes"));
    assert!(rows.len() > 20);
    for row in &rows[1..] {
        assert_eq!(row.split(',').count(), 9, "{row}");
    }
}

#[test]
fn bad_arguments_print_usage() {
    let out = Command::new(env!("CARGO_BIN_EXE_vathidb-bench"))
        .arg("--records")
        .arg("zero")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
