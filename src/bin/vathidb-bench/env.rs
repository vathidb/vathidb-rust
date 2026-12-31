//! The machine and build a run was made on, printed as `#` lines above the results.

use std::process::Command;

/// Lines describing hardware, OS, compiler and build mode.
pub fn describe(args: &str) -> Vec<String> {
    let mode = if cfg!(debug_assertions) {
        "debug (numbers are not meaningful)"
    } else {
        "release"
    };
    vec![
        format!("# vathidb-bench {}", env!("CARGO_PKG_VERSION")),
        format!("# args: {args}"),
        format!("# build: {mode}"),
        format!(
            "# target: {}-{}",
            std::env::consts::ARCH,
            std::env::consts::OS
        ),
        format!("# cpu: {}", cpu_model()),
        format!(
            "# cores: {}",
            std::thread::available_parallelism().map_or(0, |n| n.get())
        ),
        format!("# rustc on PATH: {}", command_line("rustc", &["--version"])),
        format!("# kernel: {}", command_line("uname", &["-sr"])),
        format!("# temp dir: {}", std::env::temp_dir().display()),
    ]
}

/// Peak resident memory in KiB (Linux), or `None` elsewhere.
pub fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn cpu_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .map(str::to_owned)
        })
        .and_then(|l| l.split(':').nth(1).map(|m| m.trim().to_owned()))
        .unwrap_or_else(|| "unknown".into())
}

fn command_line(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}
