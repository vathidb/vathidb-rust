//! Any text given to the SQL parser parses or fails with an error, and never panics; a parsed
//! query runs on any JSON document without panicking.

#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::json;
use vathidb::query::{Query, Row};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(q) = Query::sql(text) else {
        return;
    };
    let doc = json!({"a": 1, "b": {"c": "Pooja"}, "d": [true, null, 2.5]});
    let _ = q.matches(&doc);
    let _ = q.finish(vec![Row {
        key: "pooja".into(),
        doc,
    }]);
});
