//! `find` and `search`: conditions and options from the command line.

use serde_json::Value;
use vathidb::Store;
use vathidb::query::{Filter, Order, Query, Row};

use crate::CliError;

/// Operators, longest first so `>=` is not read as `>`.
const OPS: [&str; 7] = [">=", "<=", "!=", "^=", "=", ">", "<"];

/// `find <collection> [field<op>value ...] [--sort [-]field] [--select a,b] [--limit N]`.
pub fn parse_find(args: &[String]) -> Result<Query, CliError> {
    let (collection, rest) = args
        .split_first()
        .ok_or_else(|| usage("find needs a collection"))?;
    let mut q = Query::new(collection);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .ok_or_else(|| usage(&format!("{a} needs a value")))
        };
        q = match a.as_str() {
            "--sort" => {
                let f = value()?;
                match f.strip_prefix('-') {
                    Some(f) => q.sort(f, Order::Descending),
                    None => q.sort(f, Order::Ascending),
                }
            }
            "--select" => q.select(&value()?.split(',').collect::<Vec<_>>()),
            "--limit" => q.limit(number(value()?)?),
            cond => q.filter(condition(cond)?),
        };
    }
    Ok(q)
}

/// `search <collection> <field> <words> [--limit N]`: collection, field, words and limit.
/// `--limit` may stand anywhere after the field, as in `find`, and needs a value.
pub fn parse_search(args: &[String]) -> Result<(String, String, String, usize), CliError> {
    let (mut limit, mut words) = (10, Vec::new());
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        if a == "--limit" {
            let n = it.next().ok_or_else(|| usage("--limit needs a value"))?;
            limit = number(n)?;
        } else {
            words.push(a.as_str());
        }
    }
    match args {
        [c, f, ..] if !words.is_empty() && !f.starts_with("--") => {
            Ok((c.clone(), f.clone(), words.join(" "), limit))
        }
        _ => Err(usage("search needs a collection, a field and words")),
    }
}

/// One line per row: the key, a tab, then the document as JSON.
pub fn show_rows(rows: &[Row]) -> String {
    rows.iter()
        .map(|r| format!("{}\t{}", r.key, r.doc))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Index the field, search it, and print key, score and document per line.
pub fn search(
    store: &mut Store,
    c: &str,
    f: &str,
    words: &str,
    n: usize,
) -> Result<String, CliError> {
    store.create_text_index(c, f)?;
    let hits = store.search(c, f, words, n)?;
    Ok(hits
        .iter()
        .map(|h| format!("{}\t{:.3}\t{}", h.key, h.score, h.doc))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// `field<op>value`; the value is JSON if it parses as JSON, otherwise text.
fn condition(arg: &str) -> Result<Filter, CliError> {
    let (at, op) = OPS
        .iter()
        .filter_map(|op| arg.find(op).map(|i| (i, *op)))
        .min_by_key(|(i, op)| (*i, std::cmp::Reverse(op.len())))
        .ok_or_else(|| usage(&format!("not a condition: {arg}")))?;
    let (field, raw) = (arg[..at].to_owned(), &arg[at + op.len()..]);
    if field.is_empty() {
        return Err(usage(&format!("no field in condition: {arg}")));
    }
    let v = serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned()));
    Ok(match op {
        ">=" => Filter::Gte(field, v),
        "<=" => Filter::Lte(field, v),
        "!=" => Filter::Ne(field, v),
        "^=" => Filter::StartsWith(field, raw.to_owned()),
        "=" => Filter::Eq(field, v),
        ">" => Filter::Gt(field, v),
        _ => Filter::Lt(field, v),
    })
}

fn number(s: &str) -> Result<usize, CliError> {
    s.parse().map_err(|_| usage(&format!("not a number: {s}")))
}

fn usage(msg: &str) -> CliError {
    CliError::Usage(msg.to_owned())
}
