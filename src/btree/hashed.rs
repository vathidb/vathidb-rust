//! Root hashes and proofs for the in-memory tree.

use std::ops::Bound;

use super::BTree;
use super::auth::{Loaded, Nodes, Proof, Span, internal_hash, leaf_hash, prove};
use super::node::{Node, NodeId};
use crate::VathiDbError;

/// The tree with every node's hash worked out, indexed like its arena.
struct Hashed<'a> {
    tree: &'a BTree,
    hashes: Vec<[u8; 32]>,
}

impl<'a> Hashed<'a> {
    fn new(tree: &'a BTree) -> Self {
        let mut hashes = vec![[0; 32]; tree.nodes.len()];
        fill(tree, tree.root, &mut hashes);
        Hashed { tree, hashes }
    }
}

fn fill(tree: &BTree, id: NodeId, hashes: &mut [[u8; 32]]) {
    hashes[id] = match &tree.nodes[id] {
        Node::Leaf(l) => leaf_hash(&l.keys, &l.vals),
        Node::Internal(n) => {
            for &c in &n.children {
                fill(tree, c, hashes);
            }
            let kids: Vec<_> = n.children.iter().map(|&c| hashes[c]).collect();
            internal_hash(&n.keys, &kids)
        }
        Node::Free => [0; 32],
    };
}

impl Nodes for Hashed<'_> {
    type Id = NodeId;

    fn root(&self) -> (NodeId, [u8; 32]) {
        (self.tree.root, self.hashes[self.tree.root])
    }

    fn load(&self, id: NodeId, _: &[u8; 32]) -> Result<Loaded<NodeId>, VathiDbError> {
        Ok(match &self.tree.nodes[id] {
            Node::Leaf(l) => Loaded::Leaf(l.keys.clone(), l.vals.clone()),
            Node::Internal(n) => Loaded::Internal(
                n.keys.clone(),
                n.children.iter().map(|&c| (c, self.hashes[c])).collect(),
            ),
            Node::Free => return Err(VathiDbError::Corrupt(id as u64)),
        })
    }
}

impl BTree {
    /// SHA-256 over the whole tree; equal trees of the same shape have equal roots.
    pub fn root_hash(&self) -> [u8; 32] {
        Hashed::new(self).root().1
    }

    /// A proof of the entries in `(start, end)`, to check with `Proof::verify` against
    /// `root_hash`.
    pub fn prove(&self, start: Bound<&[u8]>, end: Bound<&[u8]>) -> Proof {
        // The in-memory arena always holds the nodes it links to.
        prove(&Hashed::new(self), &Span::new(start, end)).unwrap_or(Proof::Hash([0; 32]))
    }

    /// `prove` and `root_hash` together, hashing the tree once for both.
    pub fn prove_with_root(&self, start: Bound<&[u8]>, end: Bound<&[u8]>) -> (Proof, [u8; 32]) {
        let hashed = Hashed::new(self);
        let proof = prove(&hashed, &Span::new(start, end)).unwrap_or(Proof::Hash([0; 32]));
        (proof, hashed.root().1)
    }

    /// A proof that shows `key`'s value, or that the tree doesn't hold it.
    pub fn prove_key(&self, key: &[u8]) -> Proof {
        self.prove(Bound::Included(key), Bound::Included(key))
    }
}
