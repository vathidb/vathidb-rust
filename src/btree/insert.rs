//! Insertion: add to a leaf, split nodes that overflow, grow a new root when the root splits.

use super::BTree;
use super::node::{Internal, Leaf, Node, NodeId, child_slot};

/// A node split: the separator key and the new right-hand node.
type Split = Option<(Vec<u8>, NodeId)>;

impl BTree {
    /// Insert or replace; returns the previous value for `key`, if any.
    pub fn insert(&mut self, key: &[u8], val: u64) -> Option<u64> {
        let (old, split) = self.insert_at(self.root, key, val);
        if let Some((sep, right)) = split {
            let left = self.root;
            self.root = self.alloc(Node::Internal(Internal {
                keys: vec![sep],
                children: vec![left, right],
            }));
        }
        if old.is_none() {
            self.len += 1;
        }
        old
    }

    fn insert_at(&mut self, id: NodeId, key: &[u8], val: u64) -> (Option<u64>, Split) {
        match self.take(id) {
            Node::Leaf(mut leaf) => {
                let result = match leaf.keys.binary_search_by(|k| k.as_slice().cmp(key)) {
                    Ok(i) => (Some(std::mem::replace(&mut leaf.vals[i], val)), None),
                    Err(i) => {
                        leaf.keys.insert(i, key.to_vec());
                        leaf.vals.insert(i, val);
                        (None, self.split_leaf_if_full(&mut leaf))
                    }
                };
                self.put(id, Node::Leaf(leaf));
                result
            }
            Node::Internal(mut node) => {
                let slot = child_slot(&node.keys, key);
                self.put(id, Node::Internal(Internal::default()));
                let (old, split) = self.insert_at(node.children[slot], key, val);
                let up = split.and_then(|(sep, right)| {
                    node.keys.insert(slot, sep);
                    node.children.insert(slot + 1, right);
                    self.split_internal_if_full(&mut node)
                });
                self.put(id, Node::Internal(node));
                (old, up)
            }
            Node::Free => unreachable!("tree points at a freed node"),
        }
    }

    /// Move the upper half into a new leaf, linked after this one.
    fn split_leaf_if_full(&mut self, leaf: &mut Leaf) -> Split {
        if leaf.keys.len() <= self.max_keys() {
            return None;
        }
        let mid = leaf.keys.len() / 2;
        let right = Leaf {
            keys: leaf.keys.split_off(mid),
            vals: leaf.vals.split_off(mid),
            next: leaf.next,
        };
        let sep = right.keys[0].clone();
        let right_id = self.alloc(Node::Leaf(right));
        leaf.next = Some(right_id);
        Some((sep, right_id))
    }

    /// Move the upper half into a new node; the middle key moves up to the parent.
    fn split_internal_if_full(&mut self, node: &mut Internal) -> Split {
        if node.keys.len() <= self.max_keys() {
            return None;
        }
        let mid = node.keys.len() / 2;
        let right_keys = node.keys.split_off(mid + 1);
        let sep = node.keys.pop().expect("mid key exists");
        let right = Internal {
            keys: right_keys,
            children: node.children.split_off(mid + 1),
        };
        Some((sep, self.alloc(Node::Internal(right))))
    }
}
