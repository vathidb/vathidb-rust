//! Crafted page files: shared nodes and very deep trees are refused, not followed.

use std::ops::Bound;

use super::auth::{internal_hash, leaf_hash};
use super::disk::DiskTree;

/// A page file under construction: node bodies, each with its offset and hash.
struct Pages(Vec<u8>);

impl Pages {
    fn node(&mut self, body: Vec<u8>, hash: [u8; 32]) -> (u64, [u8; 32]) {
        let at = self.0.len() as u64;
        self.0.extend((body.len() as u32).to_be_bytes());
        self.0.extend(body);
        (at, hash)
    }

    fn leaf(&mut self, key: &[u8], val: u64) -> (u64, [u8; 32]) {
        let mut b = vec![0];
        b.extend(1u32.to_be_bytes());
        b.extend((key.len() as u32).to_be_bytes());
        b.extend(key);
        b.extend(val.to_be_bytes());
        self.node(b, leaf_hash(&[key.to_vec()], &[val]))
    }

    fn inner(&mut self, kids: [(u64, [u8; 32]); 2]) -> (u64, [u8; 32]) {
        let mut b = vec![1];
        b.extend(1u32.to_be_bytes());
        b.extend(1u32.to_be_bytes());
        b.push(b'm');
        for (at, h) in kids {
            b.extend(at.to_be_bytes());
            b.extend(h);
        }
        self.node(b, internal_hash(&[b"m".to_vec()], &[kids[0].1, kids[1].1]))
    }

    fn finish(mut self, root: (u64, [u8; 32]), name: &str) -> DiskTree {
        self.0.extend(root.0.to_be_bytes());
        self.0.extend(root.1);
        self.0.extend(0u64.to_be_bytes());
        let size = self.0.len() as u64 + 16;
        self.0.extend(size.to_be_bytes());
        self.0.extend(b"VATHIEND");
        let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        std::fs::write(&path, &self.0).unwrap();
        let tree = DiskTree::open(&path).unwrap();
        let _ = std::fs::remove_file(path);
        tree
    }
}

#[test]
fn shared_nodes_stop_the_count_instead_of_visiting_every_path() {
    let mut p = Pages(b"VATHIBT2".to_vec());
    let mut level = [p.leaf(b"a", 1), p.leaf(b"z", 2)];
    for _ in 0..40 {
        level = [p.inner(level), p.inner(level)];
    }
    let root = p.inner(level);
    assert!(p.finish(root, "pooja-shared-pages").len().is_err());
}

#[test]
fn a_tree_deeper_than_any_real_one_is_refused() {
    let mut p = Pages(b"VATHIBT2".to_vec());
    let mut node = p.leaf(b"a", 1);
    for _ in 0..200 {
        let side = p.leaf(b"z", 2);
        node = p.inner([node, side]);
    }
    let tree = p.finish(node, "pooja-deep-pages");
    assert!(tree.range(Bound::Unbounded, Bound::Unbounded).is_err());
    assert!(tree.get(b"a").is_err());
}
