//! Indexes. Keys are encoded so that comparing their bytes gives the same order as comparing values.

mod key;
mod number;

pub use key::{Direction, KeyValue, encode_key, prefix_end, with_record_id};
