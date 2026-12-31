//! Deletion: remove from a leaf, then fix underfull nodes by borrowing from a sibling or merging.

use super::BTree;
use super::node::{Node, NodeId, child_slot};

impl BTree {
    /// Remove `key`; returns its value if it was present.
    pub fn remove(&mut self, key: &[u8]) -> Option<u64> {
        let old = self.remove_at(self.root, key)?;
        self.len -= 1;
        // A root with no keys left has one child, which becomes the new root.
        if let Node::Internal(n) = &self.nodes[self.root]
            && n.keys.is_empty()
        {
            let child = n.children[0];
            self.release(self.root);
            self.root = child;
        }
        Some(old)
    }

    fn remove_at(&mut self, id: NodeId, key: &[u8]) -> Option<u64> {
        let (child, slot) = match &mut self.nodes[id] {
            Node::Leaf(leaf) => {
                let i = leaf.keys.binary_search_by(|k| k.as_slice().cmp(key)).ok()?;
                leaf.keys.remove(i);
                return Some(leaf.vals.remove(i));
            }
            Node::Internal(n) => {
                let slot = child_slot(&n.keys, key);
                (n.children[slot], slot)
            }
            Node::Free => unreachable!("tree points at a freed node"),
        };
        let old = self.remove_at(child, key)?;
        if self.nodes[child].key_count() < self.min_keys(child) {
            self.rebalance(id, slot);
        }
        Some(old)
    }

    /// Child `slot` of `parent` is underfull: borrow from a sibling, or merge with one.
    fn rebalance(&mut self, parent: NodeId, slot: usize) {
        let siblings = match &self.nodes[parent] {
            Node::Internal(n) => (
                slot.checked_sub(1),
                n.children.get(slot + 1).map(|_| slot + 1),
            ),
            _ => unreachable!("only internal nodes have children"),
        };
        match siblings {
            (Some(left), _) if self.can_lend(parent, left) => self.borrow_from_left(parent, slot),
            (_, Some(right)) if self.can_lend(parent, right) => {
                self.borrow_from_right(parent, slot)
            }
            (Some(left), _) => self.merge(parent, left),
            (None, Some(_)) => self.merge(parent, slot),
            (None, None) => unreachable!("internal nodes have at least two children"),
        }
    }

    fn child(&self, parent: NodeId, slot: usize) -> NodeId {
        match &self.nodes[parent] {
            Node::Internal(n) => n.children[slot],
            _ => unreachable!("only internal nodes have children"),
        }
    }

    fn can_lend(&self, parent: NodeId, slot: usize) -> bool {
        let id = self.child(parent, slot);
        self.nodes[id].key_count() > self.min_keys(id)
    }

    /// Move the left sibling's last entry into the front of child `slot`.
    fn borrow_from_left(&mut self, parent: NodeId, slot: usize) {
        let (left_id, child_id) = (self.child(parent, slot - 1), self.child(parent, slot));
        let (Node::Internal(mut p), mut left, mut child) =
            (self.take(parent), self.take(left_id), self.take(child_id))
        else {
            unreachable!("parent is internal")
        };
        match (&mut left, &mut child) {
            (Node::Leaf(l), Node::Leaf(c)) => {
                c.keys.insert(0, l.keys.pop().expect("lender has keys"));
                c.vals.insert(0, l.vals.pop().expect("lender has values"));
                p.keys[slot - 1] = c.keys[0].clone();
            }
            (Node::Internal(l), Node::Internal(c)) => {
                let down = std::mem::replace(&mut p.keys[slot - 1], l.keys.pop().expect("keys"));
                c.keys.insert(0, down);
                c.children.insert(0, l.children.pop().expect("children"));
            }
            _ => unreachable!("siblings are at the same level"),
        }
        self.put(parent, Node::Internal(p));
        self.put(left_id, left);
        self.put(child_id, child);
    }

    /// Move the right sibling's first entry onto the end of child `slot`.
    fn borrow_from_right(&mut self, parent: NodeId, slot: usize) {
        let (child_id, right_id) = (self.child(parent, slot), self.child(parent, slot + 1));
        let (Node::Internal(mut p), mut child, mut right) =
            (self.take(parent), self.take(child_id), self.take(right_id))
        else {
            unreachable!("parent is internal")
        };
        match (&mut child, &mut right) {
            (Node::Leaf(c), Node::Leaf(r)) => {
                c.keys.push(r.keys.remove(0));
                c.vals.push(r.vals.remove(0));
                p.keys[slot] = r.keys[0].clone();
            }
            (Node::Internal(c), Node::Internal(r)) => {
                let down = std::mem::replace(&mut p.keys[slot], r.keys.remove(0));
                c.keys.push(down);
                c.children.push(r.children.remove(0));
            }
            _ => unreachable!("siblings are at the same level"),
        }
        self.put(parent, Node::Internal(p));
        self.put(child_id, child);
        self.put(right_id, right);
    }

    /// Merge child `slot + 1` into child `slot` and drop the separator between them.
    fn merge(&mut self, parent: NodeId, slot: usize) {
        let (left_id, right_id) = (self.child(parent, slot), self.child(parent, slot + 1));
        let (Node::Internal(mut p), mut left, right) =
            (self.take(parent), self.take(left_id), self.take(right_id))
        else {
            unreachable!("parent is internal")
        };
        let sep = p.keys.remove(slot);
        p.children.remove(slot + 1);
        match (&mut left, right) {
            (Node::Leaf(l), Node::Leaf(r)) => {
                l.keys.extend(r.keys);
                l.vals.extend(r.vals);
                l.next = r.next;
            }
            (Node::Internal(l), Node::Internal(r)) => {
                l.keys.push(sep);
                l.keys.extend(r.keys);
                l.children.extend(r.children);
            }
            _ => unreachable!("siblings are at the same level"),
        }
        self.put(parent, Node::Internal(p));
        self.put(left_id, left);
        self.release(right_id);
    }
}
