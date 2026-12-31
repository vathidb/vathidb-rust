//! Decoding one node of a B+ tree page file.

use super::auth::Loaded;

/// Decode a node body; `None` if it is malformed.
pub(super) fn parse(body: &[u8]) -> Option<Loaded<u64>> {
    let mut r = body;
    let mut take = |n: usize| -> Option<&[u8]> {
        let (head, rest) = r.split_at_checked(n)?;
        r = rest;
        Some(head)
    };
    let tag = take(1)?[0];
    let n = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
    let mut keys = Vec::with_capacity(n.min(body.len()));
    for _ in 0..n {
        let len = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
        keys.push(take(len)?.to_vec());
    }
    let u64_at = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap_or_default());
    let node = match tag {
        0 => Loaded::Leaf(
            keys,
            (0..n).map(|_| take(8).map(u64_at)).collect::<Option<_>>()?,
        ),
        1 => {
            let kids = (0..=n)
                .map(|_| Some((u64_at(take(8)?), take(32)?.try_into().ok()?)))
                .collect::<Option<_>>()?;
            Loaded::Internal(keys, kids)
        }
        _ => return None,
    };
    let _ = take;
    r.is_empty().then_some(node)
}
