//! Ordered iteration over a key range, walking the linked leaves.

use std::ops::Bound;

use super::BTree;
use super::node::{Node, NodeId};

/// Iterator over `(key, value)` pairs in key order.
pub struct Range<'a> {
    tree: &'a BTree,
    leaf: Option<NodeId>,
    pos: usize,
    end: Bound<Vec<u8>>,
}

impl BTree {
    /// Entries with keys inside `(start, end)`, in ascending order.
    pub fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>) -> Range<'_> {
        let (leaf, pos) = match start {
            Bound::Unbounded => (self.first_leaf(), 0),
            Bound::Included(k) | Bound::Excluded(k) => {
                let leaf = self.leaf_for(k);
                let Node::Leaf(l) = &self.nodes[leaf] else {
                    unreachable!("leaf_for returns a leaf")
                };
                let pos = match l.keys.binary_search_by(|x| x.as_slice().cmp(k)) {
                    Ok(i) if matches!(start, Bound::Excluded(_)) => i + 1,
                    Ok(i) | Err(i) => i,
                };
                (leaf, pos)
            }
        };
        Range {
            tree: self,
            leaf: Some(leaf),
            pos,
            end: end.map(<[u8]>::to_vec),
        }
    }

    /// Every entry, in ascending key order.
    pub fn iter(&self) -> Range<'_> {
        self.range(Bound::Unbounded, Bound::Unbounded)
    }
}

impl<'a> Iterator for Range<'a> {
    type Item = (&'a [u8], u64);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Node::Leaf(leaf) = &self.tree.nodes[self.leaf?] else {
                unreachable!("leaf chain holds only leaves")
            };
            if self.pos >= leaf.keys.len() {
                self.leaf = leaf.next;
                self.pos = 0;
                continue;
            }
            let key = leaf.keys[self.pos].as_slice();
            let past_end = match &self.end {
                Bound::Unbounded => false,
                Bound::Included(e) => key > e.as_slice(),
                Bound::Excluded(e) => key >= e.as_slice(),
            };
            if past_end {
                self.leaf = None;
                return None;
            }
            self.pos += 1;
            return Some((key, leaf.vals[self.pos - 1]));
        }
    }
}
