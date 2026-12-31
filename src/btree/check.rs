//! Structural invariant checks, used by tests and fuzzing after every operation.

use super::BTree;
use super::node::{Node, NodeId};

impl BTree {
    /// Verify every B+ tree invariant; returns a description of the first violation found.
    pub fn check_invariants(&self) -> Result<(), String> {
        let mut leaves = Vec::new();
        self.check_node(self.root, None, None, true, &mut leaves)?;
        let depths: Vec<usize> = leaves.iter().map(|&(_, d)| d).collect();
        if depths.windows(2).any(|w| w[0] != w[1]) {
            return Err("leaves are at different depths".into());
        }
        self.check_leaf_chain(&leaves.iter().map(|&(id, _)| id).collect::<Vec<_>>())
    }

    /// Check one subtree whose keys must lie in `[low, high)`; collects leaves in order.
    fn check_node(
        &self,
        id: NodeId,
        low: Option<&[u8]>,
        high: Option<&[u8]>,
        is_root: bool,
        leaves: &mut Vec<(NodeId, usize)>,
    ) -> Result<usize, String> {
        let keys = match &self.nodes[id] {
            Node::Leaf(l) => &l.keys,
            Node::Internal(n) => &n.keys,
            Node::Free => return Err(format!("node {id} is free but still linked")),
        };
        if keys.windows(2).any(|w| w[0] >= w[1]) {
            return Err(format!("node {id} keys are not strictly increasing"));
        }
        if keys.iter().any(|k| low.is_some_and(|l| k.as_slice() < l))
            || keys.iter().any(|k| high.is_some_and(|h| k.as_slice() >= h))
        {
            return Err(format!("node {id} has a key outside its range"));
        }
        if keys.len() > self.max_keys() || (!is_root && keys.len() < self.min_keys(id)) {
            return Err(format!(
                "node {id} has {} keys, outside the allowed size",
                keys.len()
            ));
        }
        let Node::Internal(n) = &self.nodes[id] else {
            leaves.push((id, 0));
            return Ok(0);
        };
        if n.children.len() != n.keys.len() + 1 {
            return Err(format!("node {id} has mismatched keys and children"));
        }
        if is_root && n.keys.is_empty() {
            return Err("internal root has no keys".into());
        }
        let first_leaf = leaves.len();
        for (i, &child) in n.children.iter().enumerate() {
            let lo = if i == 0 {
                low
            } else {
                Some(n.keys[i - 1].as_slice())
            };
            let hi = n.keys.get(i).map(Vec::as_slice).or(high);
            self.check_node(child, lo, hi, false, leaves)?;
        }
        leaves[first_leaf..].iter_mut().for_each(|(_, d)| *d += 1);
        Ok(0)
    }

    /// The leaf links must visit exactly the leaves in tree order, and hold `len` keys.
    fn check_leaf_chain(&self, in_order: &[NodeId]) -> Result<(), String> {
        let mut chain = Vec::new();
        let mut next = Some(self.first_leaf());
        let mut count = 0;
        while let Some(id) = next {
            let Node::Leaf(l) = &self.nodes[id] else {
                return Err(format!("leaf chain reaches non-leaf {id}"));
            };
            if l.keys.len() != l.vals.len() {
                return Err(format!("leaf {id} has mismatched keys and values"));
            }
            if chain.len() > in_order.len() {
                return Err("leaf chain has a cycle".into());
            }
            count += l.keys.len();
            chain.push(id);
            next = l.next;
        }
        if chain != in_order {
            return Err("leaf chain does not match tree order".into());
        }
        if count != self.len {
            return Err(format!("tree holds {count} keys but len is {}", self.len));
        }
        Ok(())
    }
}
