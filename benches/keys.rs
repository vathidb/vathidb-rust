//! Speed of index key encoding: `cargo bench --bench keys`.

use criterion::{Criterion, criterion_group, criterion_main};
use vathidb::index::{Direction, KeyValue, encode_key, with_record_id};

fn encode(c: &mut Criterion) {
    let compound = [
        (
            KeyValue::Text("pooja@example.com".into()),
            Direction::Ascending,
        ),
        (KeyValue::Int(1_700_000_000), Direction::Descending),
        (KeyValue::Float(42.5), Direction::Ascending),
    ];
    c.bench_function("encode 3-field compound key + record id", |b| {
        b.iter(|| with_record_id(encode_key(&compound).unwrap(), 7))
    });
}

criterion_group!(benches, encode);
criterion_main!(benches);
