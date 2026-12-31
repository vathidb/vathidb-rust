//! `vathidb-bench`: repeatable measurements of VathiDB's costs, printed as CSV.
//! Run in release mode: `cargo run --release --bin vathidb-bench -- [--quick] [--records N]`.
//! `--batch N` writes N records per commit; `--only btree` measures the authenticated B+ tree.

mod btree;
mod crypto;
mod env;
mod stats;
mod storage;

use std::process::ExitCode;

const USAGE: &str =
    "usage: vathidb-bench [--quick] [--records N] [--batch N] [--only crypto|storage|btree]";
const RECORD_SIZES: [usize; 2] = [100, 1024];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(opts) = parse(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    for line in env::describe(&args.join(" ")) {
        println!("{line}");
    }
    println!("{}", stats::HEADER);
    let runs = |group| opts.only.is_none_or(|o| o == group);
    if runs("crypto") {
        crypto::run(opts.quick)
            .iter()
            .for_each(|r| println!("{}", r.csv()));
    }
    if runs("storage") {
        for size in RECORD_SIZES {
            let (rows, notes) = storage::run(opts.records, size, opts.batch);
            rows.iter().for_each(|r| println!("{}", r.csv()));
            notes.iter().for_each(|n| println!("{n}"));
        }
    }
    if runs("btree") {
        let (rows, notes) = btree::run(opts.records);
        rows.iter().for_each(|r| println!("{}", r.csv()));
        notes.iter().for_each(|n| println!("{n}"));
    }
    if let Some(kib) = env::peak_rss_kib() {
        println!("# peak rss: {kib} KiB");
    }
    ExitCode::SUCCESS
}

struct Opts {
    quick: bool,
    records: usize,
    batch: usize,
    only: Option<&'static str>,
}

fn parse(args: &[String]) -> Option<Opts> {
    let mut opts = Opts {
        quick: false,
        records: 1000,
        batch: 1,
        only: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--quick" => {
                opts.quick = true;
                opts.records = opts.records.min(100);
            }
            "--records" => opts.records = it.next()?.parse().ok().filter(|&n| n > 0)?,
            "--batch" => opts.batch = it.next()?.parse().ok().filter(|&n| n > 0)?,
            "--only" => {
                opts.only = match it.next()?.as_str() {
                    "crypto" => Some("crypto"),
                    "storage" => Some("storage"),
                    "btree" => Some("btree"),
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    Some(opts)
}
