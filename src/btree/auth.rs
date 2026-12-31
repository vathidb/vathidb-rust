//! Authenticated B+ tree: a SHA-256 hash over every node, and proofs of the entries in a key
//! range checked against the root hash alone. A point lookup is the range `[key, key]`: its
//! proof shows the value, or that the key is absent.

use std::ops::Bound;

use sha2::{Digest, Sha256};

use crate::VathiDbError;

/// A node of a proof: leaves and internal nodes on the way to the range, and the hashes of the
/// subtrees beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// A leaf with all its entries.
    Leaf {
        /// Keys, ascending.
        keys: Vec<Vec<u8>>,
        /// The value of each key.
        vals: Vec<u64>,
    },
    /// An internal node; child `i` covers keys in `[keys[i-1], keys[i])`.
    Internal {
        /// Separator keys.
        keys: Vec<Vec<u8>>,
        /// One more child than keys.
        children: Vec<Proof>,
    },
    /// A subtree outside the range, given only by its hash.
    Hash([u8; 32]),
}

/// Hash of a leaf.
pub(super) fn leaf_hash(keys: &[Vec<u8>], vals: &[u64]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0]);
    h.update((keys.len() as u32).to_be_bytes());
    for (k, v) in keys.iter().zip(vals) {
        h.update((k.len() as u32).to_be_bytes());
        h.update(k);
        h.update(v.to_be_bytes());
    }
    h.finalize().into()
}

/// Hash of an internal node from its separators and its children's hashes.
pub(super) fn internal_hash(keys: &[Vec<u8>], children: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1]);
    h.update((keys.len() as u32).to_be_bytes());
    for k in keys {
        h.update((k.len() as u32).to_be_bytes());
        h.update(k);
    }
    for c in children {
        h.update(c);
    }
    h.finalize().into()
}

/// A key range, owned.
#[derive(Debug, Clone)]
pub(super) struct Span {
    pub start: Bound<Vec<u8>>,
    pub end: Bound<Vec<u8>>,
}

impl Span {
    pub fn new(start: Bound<&[u8]>, end: Bound<&[u8]>) -> Self {
        Span {
            start: start.map(<[u8]>::to_vec),
            end: end.map(<[u8]>::to_vec),
        }
    }

    /// True if keys in `[lo, hi)` (`None` for no bound) can fall inside the span.
    pub fn meets(&self, lo: Option<&[u8]>, hi: Option<&[u8]>) -> bool {
        let below = match (&self.start, hi) {
            (Bound::Included(s) | Bound::Excluded(s), Some(hi)) => hi <= s.as_slice(),
            _ => false,
        };
        let above = match (&self.end, lo) {
            (Bound::Included(e), Some(lo)) => lo > e.as_slice(),
            (Bound::Excluded(e), Some(lo)) => lo >= e.as_slice(),
            _ => false,
        };
        !below && !above
    }

    pub fn contains(&self, key: &[u8]) -> bool {
        let after = match &self.start {
            Bound::Included(s) => key >= s.as_slice(),
            Bound::Excluded(s) => key > s.as_slice(),
            Bound::Unbounded => true,
        };
        after
            && match &self.end {
                Bound::Included(e) => key <= e.as_slice(),
                Bound::Excluded(e) => key < e.as_slice(),
                Bound::Unbounded => true,
            }
    }
}

/// The key range a child of an internal node covers.
pub(super) fn child_bounds<'a>(
    keys: &'a [Vec<u8>],
    i: usize,
    lo: Option<&'a [u8]>,
    hi: Option<&'a [u8]>,
) -> (Option<&'a [u8]>, Option<&'a [u8]>) {
    let lo = i.checked_sub(1).map_or(lo, |j| Some(keys[j].as_slice()));
    (lo, keys.get(i).map_or(hi, |k| Some(k.as_slice())))
}

impl Proof {
    /// The hash of the subtree this proof stands for.
    pub fn hash(&self) -> [u8; 32] {
        match self {
            Proof::Leaf { keys, vals } => leaf_hash(keys, vals),
            Proof::Internal { keys, children } => {
                let hashes: Vec<_> = children.iter().map(Proof::hash).collect();
                internal_hash(keys, &hashes)
            }
            Proof::Hash(h) => *h,
        }
    }

    /// Check the proof against `root` and return every entry in the range, in key order.
    /// Fails if the proof doesn't hash to `root`, leaves out part of the range, or places an
    /// entry outside the node that should hold it.
    pub fn verify(
        &self,
        root: &[u8; 32],
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, u64)>, VathiDbError> {
        // No real tree is deeper; checked first, as hashing recurses once per level.
        if !self.within(MAX_DEPTH + 1) {
            return Err(VathiDbError::Authentication);
        }
        if &self.hash() != root {
            return Err(VathiDbError::Authentication);
        }
        let mut out = Vec::new();
        self.collect(&Span::new(start, end), None, None, &mut out)?;
        Ok(out)
    }

    /// True if no path from here is more than `most` nodes long, found without recursion.
    fn within(&self, most: usize) -> bool {
        let mut todo = vec![(self, 1)];
        while let Some((p, depth)) = todo.pop() {
            if depth > most {
                return false;
            }
            if let Proof::Internal { children, .. } = p {
                todo.extend(children.iter().map(|c| (c, depth + 1)));
            }
        }
        true
    }

    /// Check a point proof: `Some(value)` if `key` is in the tree, `None` if it is proven absent.
    pub fn verify_key(&self, root: &[u8; 32], key: &[u8]) -> Result<Option<u64>, VathiDbError> {
        let found = self.verify(root, Bound::Included(key), Bound::Included(key))?;
        Ok(found.first().map(|(_, v)| *v))
    }

    fn collect(
        &self,
        span: &Span,
        lo: Option<&[u8]>,
        hi: Option<&[u8]>,
        out: &mut Vec<(Vec<u8>, u64)>,
    ) -> Result<(), VathiDbError> {
        let bad = VathiDbError::Authentication;
        match self {
            Proof::Hash(_) => Err(bad),
            Proof::Leaf { keys, vals } => {
                let sorted = keys.windows(2).all(|w| w[0] < w[1]);
                let inside = keys.iter().all(|k| {
                    lo.is_none_or(|lo| k.as_slice() >= lo) && hi.is_none_or(|hi| k.as_slice() < hi)
                });
                if !sorted || !inside || keys.len() != vals.len() {
                    return Err(bad);
                }
                let hits = keys.iter().zip(vals).filter(|(k, _)| span.contains(k));
                out.extend(hits.map(|(k, v)| (k.clone(), *v)));
                Ok(())
            }
            Proof::Internal { keys, children } => {
                if children.len() != keys.len() + 1 || !keys.windows(2).all(|w| w[0] < w[1]) {
                    return Err(bad);
                }
                for (i, child) in children.iter().enumerate() {
                    let (clo, chi) = child_bounds(keys, i, lo, hi);
                    if span.meets(clo, chi) {
                        child.collect(span, clo, chi, out)?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// A node as a prover sees it: its contents, and for an internal node each child's handle and
/// hash.
pub(super) enum Loaded<Id> {
    Leaf(Vec<Vec<u8>>, Vec<u64>),
    Internal(Vec<Vec<u8>>, Vec<(Id, [u8; 32])>),
}

/// Somewhere nodes can be read from: memory or a page file.
pub(super) trait Nodes {
    type Id: Copy;
    fn root(&self) -> (Self::Id, [u8; 32]);
    fn load(&self, id: Self::Id, hash: &[u8; 32]) -> Result<Loaded<Self::Id>, VathiDbError>;
    /// The most node loads one proof may take: more means nodes are shared, as no real tree does.
    fn most_loads(&self) -> Result<usize, VathiDbError> {
        Ok(usize::MAX)
    }
}

/// A proof of the entries of `nodes` in the span.
pub(super) fn prove<N: Nodes>(nodes: &N, span: &Span) -> Result<Proof, VathiDbError> {
    let (id, hash) = nodes.root();
    let mut loads = nodes.most_loads()?;
    build(nodes, id, &hash, span, (None, None), 0, &mut loads)
}

/// Deeper than any real tree: a crafted file this deep would otherwise overflow the stack.
pub(super) const MAX_DEPTH: usize = 64;

fn build<N: Nodes>(
    nodes: &N,
    id: N::Id,
    hash: &[u8; 32],
    span: &Span,
    (lo, hi): (Option<&[u8]>, Option<&[u8]>),
    depth: usize,
    loads: &mut usize,
) -> Result<Proof, VathiDbError> {
    *loads = loads
        .checked_sub(1)
        .ok_or(VathiDbError::Corrupt(depth as u64))?;
    if depth > MAX_DEPTH {
        return Err(VathiDbError::Corrupt(depth as u64));
    }
    Ok(match nodes.load(id, hash)? {
        Loaded::Leaf(keys, vals) => Proof::Leaf { keys, vals },
        Loaded::Internal(keys, kids) => {
            let mut children = Vec::with_capacity(kids.len());
            for (i, (child, h)) in kids.iter().enumerate() {
                let (clo, chi) = child_bounds(&keys, i, lo, hi);
                children.push(match span.meets(clo, chi) {
                    true => build(nodes, *child, h, span, (clo, chi), depth + 1, loads)?,
                    false => Proof::Hash(*h),
                });
            }
            Proof::Internal { keys, children }
        }
    })
}
