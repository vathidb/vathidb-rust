//! In-memory B+ tree from byte keys to record IDs (Bayer & McCreight, 1972; Comer, 1979).
//!
//! Values live only in leaves, internal nodes hold separator keys, and leaves are linked for
//! range scans. Full nodes split; underfull nodes borrow from a sibling before merging.
//! Every node has a SHA-256 hash, so entries can be proven against the root hash, and a tree
//! can be written to a page file and read from it without loading it whole.

mod auth;
mod check;
#[cfg(test)]
mod crafted_tests;
mod disk;
mod hashed;
mod insert;
mod node;
mod page;
mod range;
mod remove;

pub use auth::Proof;
pub use disk::DiskTree;
pub use range::Range;

use node::{Leaf, Node, NodeId, child_slot};

/// Smallest allowed order: every internal node has at least two children.
const MIN_ORDER: usize = 3;

/// A B+ tree mapping byte keys to `u64` values.
#[derive(Debug, Clone)]
pub struct BTree {
    nodes: Vec<Node>,
    free: Vec<NodeId>,
    root: NodeId,
    len: usize,
    order: usize,
}

impl BTree {
    /// A tree whose nodes hold up to `order` children (and `order - 1` keys); minimum 3.
    pub fn new(order: usize) -> Self {
        BTree {
            nodes: vec![Node::Leaf(Leaf::default())],
            free: Vec::new(),
            root: 0,
            len: 0,
            order: order.max(MIN_ORDER),
        }
    }

    /// Number of keys stored.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if the tree holds no keys.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The value stored for `key`, if any.
    pub fn get(&self, key: &[u8]) -> Option<u64> {
        let leaf = self.leaf_for(key);
        let Node::Leaf(l) = &self.nodes[leaf] else {
            return None;
        };
        let i = l.keys.binary_search_by(|k| k.as_slice().cmp(key)).ok()?;
        Some(l.vals[i])
    }

    /// The leaf whose key range contains `key`.
    fn leaf_for(&self, key: &[u8]) -> NodeId {
        let mut id = self.root;
        while let Node::Internal(n) = &self.nodes[id] {
            id = n.children[child_slot(&n.keys, key)];
        }
        id
    }

    /// The leftmost leaf.
    fn first_leaf(&self) -> NodeId {
        let mut id = self.root;
        while let Node::Internal(n) = &self.nodes[id] {
            id = n.children[0];
        }
        id
    }

    fn max_keys(&self) -> usize {
        self.order - 1
    }

    /// Fewest keys a non-root node may hold.
    fn min_keys(&self, id: NodeId) -> usize {
        match self.nodes[id] {
            Node::Leaf(_) => self.max_keys().div_ceil(2),
            _ => self.order.div_ceil(2) - 1,
        }
    }

    fn alloc(&mut self, node: Node) -> NodeId {
        match self.free.pop() {
            Some(id) => {
                self.nodes[id] = node;
                id
            }
            None => {
                self.nodes.push(node);
                self.nodes.len() - 1
            }
        }
    }

    fn release(&mut self, id: NodeId) {
        self.nodes[id] = Node::Free;
        self.free.push(id);
    }

    /// Take a node out of the arena to edit it alongside others; put it back with `put`.
    fn take(&mut self, id: NodeId) -> Node {
        std::mem::replace(&mut self.nodes[id], Node::Free)
    }

    fn put(&mut self, id: NodeId, node: Node) {
        self.nodes[id] = node;
    }
}
