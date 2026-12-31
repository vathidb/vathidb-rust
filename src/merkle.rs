//! Merkle tree over record hashes, laid out as in RFC 9162 (section 2.1): one root covers every
//! record, an inclusion proof shows one record is under a root in O(log n) hashes, and a
//! consistency proof shows a newer root only appends to an older one.

use sha2::{Digest, Sha256};

/// The leaf for a record: its hash with a leaf prefix, so a leaf can never pass as a node.
pub fn leaf(record_hash: &[u8; 32]) -> [u8; 32] {
    hash(&[&[0], record_hash])
}

/// An inner node over two children.
pub fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash(&[&[1], left, right])
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// The root over these leaves; the hash of nothing for no leaves.
pub fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves {
        [] => hash(&[]),
        [one] => *one,
        _ => {
            let k = split(leaves.len());
            node(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// The root over leaves `start..end` of some tree, for building proofs without the leaves.
pub type Subtree<'a> = &'a dyn Fn(usize, usize) -> [u8; 32];

/// The largest power of two below `n` (for `n >= 2`): where the tree splits.
pub fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Shows that one leaf is at `index` in a tree of `size` leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    /// Position of the leaf.
    pub index: u64,
    /// Leaves in the tree.
    pub size: u64,
    /// Sibling hashes from the leaf up to the root.
    pub path: Vec<[u8; 32]>,
}

/// The inclusion proof for leaf `index`, or `None` if it is out of range.
pub fn prove_inclusion(leaves: &[[u8; 32]], index: usize) -> Option<InclusionProof> {
    prove_inclusion_by(leaves.len(), index, &|a, b| root(&leaves[a..b]))
}

/// The inclusion proof for leaf `index` in a tree of `size` leaves whose subtree roots `sub`
/// gives.
pub fn prove_inclusion_by(size: usize, index: usize, sub: Subtree<'_>) -> Option<InclusionProof> {
    (index < size).then(|| InclusionProof {
        index: index as u64,
        size: size as u64,
        path: inclusion_path(index, 0, size, sub),
    })
}

fn inclusion_path(m: usize, start: usize, n: usize, sub: Subtree<'_>) -> Vec<[u8; 32]> {
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    let (mut path, sibling) = match m < k {
        true => (inclusion_path(m, start, k, sub), sub(start + k, start + n)),
        false => (
            inclusion_path(m - k, start + k, n - k, sub),
            sub(start, start + k),
        ),
    };
    path.push(sibling);
    path
}

/// True if the record with this hash is at `index` in the tree of `size` leaves with root
/// `root`. The position and size are the ones the caller knows, not the proof's own, as a root
/// alone does not say how many leaves it covers.
pub fn verify_inclusion(
    record_hash: &[u8; 32],
    proof: &InclusionProof,
    (index, size): (u64, u64),
    root: &[u8; 32],
) -> bool {
    if (proof.index, proof.size) != (index, size) || index >= size {
        return false;
    }
    let (mut f, mut s, mut r) = (index, size - 1, leaf(record_hash));
    for p in &proof.path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            while f & 1 == 0 && f != 0 {
                (f, s) = (f >> 1, s >> 1);
            }
        } else {
            r = node(&r, p);
        }
        (f, s) = (f >> 1, s >> 1);
    }
    s == 0 && r == *root
}

/// Shows that the tree of `new_size` leaves begins with the tree of `old_size` leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyProof {
    /// Leaves in the older tree.
    pub old_size: u64,
    /// Leaves in the newer tree.
    pub new_size: u64,
    /// The subtree hashes that link the two roots.
    pub path: Vec<[u8; 32]>,
}

/// The consistency proof from the first `old_size` leaves to all of them.
pub fn prove_consistency(leaves: &[[u8; 32]], old_size: usize) -> Option<ConsistencyProof> {
    prove_consistency_by(leaves.len(), old_size, &|a, b| root(&leaves[a..b]))
}

/// The consistency proof from the first `old_size` of `size` leaves, with subtree roots from
/// `sub`.
pub fn prove_consistency_by(
    size: usize,
    old_size: usize,
    sub: Subtree<'_>,
) -> Option<ConsistencyProof> {
    (old_size <= size).then(|| ConsistencyProof {
        old_size: old_size as u64,
        new_size: size as u64,
        path: match old_size {
            0 => Vec::new(),
            m => subproof(m, 0, size, true, sub),
        },
    })
}

fn subproof(m: usize, start: usize, n: usize, whole: bool, sub: Subtree<'_>) -> Vec<[u8; 32]> {
    if m == n {
        return if whole {
            Vec::new()
        } else {
            vec![sub(start, start + n)]
        };
    }
    let k = split(n);
    let (mut path, sibling) = match m <= k {
        true => (subproof(m, start, k, whole, sub), sub(start + k, start + n)),
        false => (
            subproof(m - k, start + k, n - k, false, sub),
            sub(start, start + k),
        ),
    };
    path.push(sibling);
    path
}

/// True if the tree of `new_size` leaves with root `new_root` only appended to the one of
/// `old_size` leaves with root `old_root`. The sizes are the ones the caller knows, not the
/// proof's own, so a proof can't pick the sizes it is checked against.
pub fn verify_consistency(
    proof: &ConsistencyProof,
    (old_size, old_root): (u64, &[u8; 32]),
    (new_size, new_root): (u64, &[u8; 32]),
) -> bool {
    let (m, n) = (old_size, new_size);
    if proof.old_size != m || proof.new_size != n || m > n {
        return false;
    }
    if m == n {
        return proof.path.is_empty() && old_root == new_root;
    }
    if m == 0 {
        return proof.path.is_empty() && *old_root == root(&[]);
    }
    let mut path = proof.path.clone();
    if m.is_power_of_two() {
        path.insert(0, *old_root);
    }
    let Some((first, rest)) = path.split_first() else {
        return false;
    };
    let (mut f, mut s) = (m - 1, n - 1);
    while f & 1 == 1 {
        (f, s) = (f >> 1, s >> 1);
    }
    let (mut fr, mut sr) = (*first, *first);
    for c in rest {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = node(c, &fr);
            sr = node(c, &sr);
            while f & 1 == 0 && f != 0 {
                (f, s) = (f >> 1, s >> 1);
            }
        } else {
            sr = node(&sr, c);
        }
        (f, s) = (f >> 1, s >> 1);
    }
    fr == *old_root && sr == *new_root && s == 0
}

/// The roots of the perfect subtrees covering the leaves so far, so a new leaf costs O(log n)
/// and the root of all leaves needs no pass over them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frontier {
    count: u64,
    /// Largest subtree first; their sizes are the set bits of `count`, high to low.
    peaks: Vec<[u8; 32]>,
    /// The last record hash added, so a caller can tell the frontier still fits its records.
    last: Option<[u8; 32]>,
}

impl Frontier {
    /// Rebuild from saved peaks and the last record hash; `None` if they do not fit `count`.
    pub fn from_peaks(count: u64, peaks: Vec<[u8; 32]>, last: Option<[u8; 32]>) -> Option<Self> {
        let fits = peaks.len() == count.count_ones() as usize && last.is_some() == (count > 0);
        fits.then_some(Frontier { count, peaks, last })
    }

    /// The last record hash added.
    pub fn last(&self) -> Option<[u8; 32]> {
        self.last
    }

    /// Leaves added so far.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The subtree roots, largest first.
    pub fn peaks(&self) -> &[[u8; 32]] {
        &self.peaks
    }

    /// Add the leaf for the next record.
    pub fn push(&mut self, record_hash: &[u8; 32]) {
        let mut h = leaf(record_hash);
        // Each trailing set bit of the old count is a peak of the same size to merge with.
        let mut merges = self.count.trailing_ones();
        while merges > 0 {
            let left = self.peaks.pop().expect("a peak per set bit");
            h = node(&left, &h);
            merges -= 1;
        }
        self.peaks.push(h);
        self.count += 1;
        self.last = Some(*record_hash);
    }

    /// The root over every leaf added.
    pub fn root(&self) -> [u8; 32] {
        let mut peaks = self.peaks.iter().rev();
        match peaks.next() {
            None => hash(&[]),
            Some(last) => peaks.fold(*last, |acc, p| node(p, &acc)),
        }
    }
}

#[cfg(test)]
mod tests;
