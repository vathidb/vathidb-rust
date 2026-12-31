//! Tree nodes, stored in an arena and addressed by index.

/// Index of a node in the arena.
pub(super) type NodeId = usize;

/// A leaf holds keys and their values; leaves are linked left to right for range scans.
#[derive(Debug, Clone, Default)]
pub(super) struct Leaf {
    pub keys: Vec<Vec<u8>>,
    pub vals: Vec<u64>,
    pub next: Option<NodeId>,
}

/// An internal node holds separator keys; child `i` covers keys in `[keys[i-1], keys[i])`.
#[derive(Debug, Clone, Default)]
pub(super) struct Internal {
    pub keys: Vec<Vec<u8>>,
    pub children: Vec<NodeId>,
}

#[derive(Debug, Clone)]
pub(super) enum Node {
    Leaf(Leaf),
    Internal(Internal),
    /// A slot on the free list.
    Free,
}

impl Node {
    pub fn key_count(&self) -> usize {
        match self {
            Node::Leaf(l) => l.keys.len(),
            Node::Internal(n) => n.keys.len(),
            Node::Free => 0,
        }
    }
}

/// Which child of an internal node a key belongs to (equal to a separator goes right).
pub(super) fn child_slot(keys: &[Vec<u8>], key: &[u8]) -> usize {
    match keys.binary_search_by(|k| k.as_slice().cmp(key)) {
        Ok(i) => i + 1,
        Err(i) => i,
    }
}
