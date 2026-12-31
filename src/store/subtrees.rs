//! Roots of complete Merkle subtrees, kept once made: the records under one never change, so a
//! proof needs O(log n) hashes instead of hashing every record again.

use std::collections::HashMap;
use std::sync::Mutex;

use super::Store;
use crate::merkle::{self, split};

/// Subtrees smaller than this are hashed again when needed, to keep the table small.
const SMALLEST: usize = 64;

/// Root of each complete subtree made so far, by first leaf and size, with the hash of its last
/// record: the hash chain makes that stand for every record under it.
#[derive(Default)]
pub(super) struct Subtrees(Mutex<HashMap<Span, Kept>>);

/// A subtree's first leaf and size.
type Span = (usize, usize);

/// The hash of a subtree's last record, and its root.
type Kept = ([u8; 32], [u8; 32]);

impl Store {
    /// The Merkle root over records `start..end`.
    pub(super) fn subtree(&self, start: usize, end: usize) -> [u8; 32] {
        let n = end - start;
        match n {
            0 => merkle::root(&[]),
            1 => merkle::leaf(&self.records[start].hash()),
            _ if n.is_power_of_two() && n >= SMALLEST => self.complete(start, n),
            _ => {
                let k = split(n);
                merkle::node(
                    &self.subtree(start, start + k),
                    &self.subtree(start + k, end),
                )
            }
        }
    }

    fn complete(&self, start: usize, n: usize) -> [u8; 32] {
        let last = self.records[start + n - 1].hash();
        let known = self
            .subtrees
            .0
            .lock()
            .ok()
            .and_then(|t| t.get(&(start, n)).copied());
        if let Some((_, root)) = known.filter(|(hash, _)| *hash == last) {
            return root;
        }
        let half = n / 2;
        let root = merkle::node(
            &self.subtree(start, start + half),
            &self.subtree(start + half, start + n),
        );
        if let Ok(mut t) = self.subtrees.0.lock() {
            t.insert((start, n), (last, root));
        }
        root
    }
}
