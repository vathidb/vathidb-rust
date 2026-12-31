//! B+ tree page files: nodes written children first, each read on demand and checked against
//! the hash its parent holds, so a tree bigger than memory can be searched and proven, and a
//! changed page is caught when read.
//!
//! Layout: `VATHIBT2`, then nodes as `[len u32][body]`, then a footer of the root's offset
//! (u64), the root hash, the entry count (u64), the file's length (u64) and `VATHIEND`, so a
//! file cut short never opens as a smaller tree. `VATHIBT1` files have no length or marker. The count is not covered by the root hash,
//! so it is never trusted: `len` counts the checked leaves instead. A body is a tag (0 leaf, 1 internal), the
//! key count (u32) and each key as `[len u32][bytes]`; then a leaf's values (u64 each), or an
//! internal node's children as `[offset u64][hash]`. Integers are big-endian.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Bound;
use std::path::Path;
use std::sync::Mutex;

use super::BTree;
use super::auth::{Loaded, Nodes, Proof, Span, internal_hash, leaf_hash, prove};
use super::node::{Node, NodeId, child_slot};
use super::page::parse;
use crate::VathiDbError;
use crate::store::Storage;

const MAGIC_V1: &[u8; 8] = b"VATHIBT1";
const MAGIC: &[u8; 8] = b"VATHIBT2";
const END: &[u8; 8] = b"VATHIEND";
const FOOTER_V1: u64 = 8 + 32 + 8;
const FOOTER: u64 = FOOTER_V1 + 8 + 8;
/// Largest node body read; anything bigger is a damaged file.
const MAX_NODE: u32 = 16 << 20;

/// A B+ tree read from a page file.
pub struct DiskTree {
    file: Mutex<File>,
    root: (u64, [u8; 32]),
}

impl BTree {
    /// Write the tree to a page file at `path`, and return its root hash (`root_hash`). It is
    /// written whole to a temp file, synced and renamed, so a failure leaves any old file as it was.
    pub fn write_pages(&self, path: &Path) -> Result<[u8; 32], VathiDbError> {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".vathidb-tmp");
        let tmp = std::path::PathBuf::from(tmp);
        let written = self.write_to(&tmp);
        let hash = written.inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })?;
        std::fs::rename(&tmp, path)?;
        crate::store::RealDisk.sync_parent(path)?;
        Ok(hash)
    }

    fn write_to(&self, path: &Path) -> Result<[u8; 32], VathiDbError> {
        let mut out = BufWriter::new(File::create(path)?);
        out.write_all(MAGIC)?;
        let mut at = MAGIC.len() as u64;
        let (root, hash) = self.write_node(self.root, &mut out, &mut at)?;
        out.write_all(&root.to_be_bytes())?;
        out.write_all(&hash)?;
        out.write_all(&(self.len as u64).to_be_bytes())?;
        out.write_all(&(at + FOOTER).to_be_bytes())?;
        out.write_all(END)?;
        out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        Ok(hash)
    }

    fn write_node(
        &self,
        id: NodeId,
        out: &mut impl Write,
        at: &mut u64,
    ) -> Result<(u64, [u8; 32]), VathiDbError> {
        let (body, hash) = match &self.nodes[id] {
            Node::Leaf(l) => {
                let mut b = keys_body(0, &l.keys);
                l.vals.iter().for_each(|v| b.extend(v.to_be_bytes()));
                (b, leaf_hash(&l.keys, &l.vals))
            }
            Node::Internal(n) => {
                let mut kids = Vec::with_capacity(n.children.len());
                for &c in &n.children {
                    kids.push(self.write_node(c, out, at)?);
                }
                let mut b = keys_body(1, &n.keys);
                for (off, h) in &kids {
                    b.extend(off.to_be_bytes());
                    b.extend(h);
                }
                let hashes: Vec<_> = kids.iter().map(|k| k.1).collect();
                (b, internal_hash(&n.keys, &hashes))
            }
            Node::Free => return Err(VathiDbError::Corrupt(id as u64)),
        };
        if body.len() > MAX_NODE as usize {
            return Err(VathiDbError::TooLarge(format!(
                "a tree node of {} bytes is over the {MAX_NODE} byte limit; use shorter keys",
                body.len()
            )));
        }
        let start = *at;
        out.write_all(&(body.len() as u32).to_be_bytes())?;
        out.write_all(&body)?;
        *at += 4 + body.len() as u64;
        Ok((start, hash))
    }
}

fn keys_body(tag: u8, keys: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![tag];
    b.extend((keys.len() as u32).to_be_bytes());
    for k in keys {
        b.extend((k.len() as u32).to_be_bytes());
        b.extend(k);
    }
    b
}

impl DiskTree {
    /// Open a page file, trusting the root hash in its footer.
    pub fn open(path: &Path) -> Result<Self, VathiDbError> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let mut magic = [0; 8];
        file.read_exact(&mut magic)?;
        let footer_len = match &magic {
            m if m == MAGIC => FOOTER,
            m if m == MAGIC_V1 => FOOTER_V1,
            _ => return Err(VathiDbError::Corrupt(0)),
        };
        if size < MAGIC.len() as u64 + footer_len {
            return Err(VathiDbError::Corrupt(0));
        }
        file.seek(SeekFrom::Start(size - footer_len))?;
        let mut footer = vec![0; footer_len as usize];
        file.read_exact(&mut footer)?;
        let num = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap_or_default());
        let whole =
            footer_len == FOOTER_V1 || (&footer[56..] == END && num(&footer[48..56]) == size);
        if !whole {
            return Err(VathiDbError::Corrupt(size));
        }
        let hash: [u8; 32] = footer[8..40].try_into().unwrap_or_default();
        Ok(DiskTree {
            file: Mutex::new(file),
            root: (num(&footer[..8]), hash),
        })
    }

    /// Open a page file and fail unless its root hash is `root`, one learned from somewhere
    /// trusted; every node read afterwards is then checked against it.
    pub fn open_expecting(path: &Path, root: &[u8; 32]) -> Result<Self, VathiDbError> {
        let tree = Self::open(path)?;
        match &tree.root.1 == root {
            true => Ok(tree),
            false => Err(VathiDbError::Authentication),
        }
    }

    /// The root hash every node is checked against.
    pub fn root_hash(&self) -> [u8; 32] {
        self.root.1
    }

    /// Number of entries, counted over every leaf, each checked against the root hash.
    pub fn len(&self) -> Result<u64, VathiDbError> {
        let mut todo = vec![self.root];
        let mut count = 0;
        let mut budget = self.most_loads()? as u64;
        while let Some((at, hash)) = todo.pop() {
            budget = budget.checked_sub(1).ok_or(VathiDbError::Corrupt(at))?;
            match self.load(at, &hash)? {
                Loaded::Leaf(keys, _) => count += keys.len() as u64,
                Loaded::Internal(_, kids) => todo.extend(kids),
            }
        }
        Ok(count)
    }

    /// True if the tree holds no entries, read from the checked root node.
    pub fn is_empty(&self) -> Result<bool, VathiDbError> {
        Ok(matches!(self.load(self.root.0, &self.root.1)?, Loaded::Leaf(k, _) if k.is_empty()))
    }

    /// The value stored for `key`, reading one node per level.
    pub fn get(&self, key: &[u8]) -> Result<Option<u64>, VathiDbError> {
        let (mut at, mut hash) = self.root;
        for _ in 0..=super::auth::MAX_DEPTH {
            match self.load(at, &hash)? {
                Loaded::Leaf(keys, vals) => {
                    let i = keys.binary_search_by(|k| k.as_slice().cmp(key));
                    return Ok(i.ok().map(|i| vals[i]));
                }
                Loaded::Internal(keys, kids) => (at, hash) = kids[child_slot(&keys, key)],
            }
        }
        Err(VathiDbError::Corrupt(at))
    }

    /// Entries with keys inside `(start, end)`, in ascending order.
    pub fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, u64)>, VathiDbError> {
        self.prove(start, end)?.verify(&self.root.1, start, end)
    }

    /// A proof of the entries in `(start, end)`, to check with `Proof::verify`.
    pub fn prove(&self, start: Bound<&[u8]>, end: Bound<&[u8]>) -> Result<Proof, VathiDbError> {
        prove(self, &Span::new(start, end))
    }

    /// A proof that shows `key`'s value, or that the tree doesn't hold it.
    pub fn prove_key(&self, key: &[u8]) -> Result<Proof, VathiDbError> {
        self.prove(Bound::Included(key), Bound::Included(key))
    }

    fn read_body(&self, at: u64) -> Result<Vec<u8>, VathiDbError> {
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        file.seek(SeekFrom::Start(at))?;
        let mut len = [0; 4];
        file.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len);
        if len > MAX_NODE {
            return Err(VathiDbError::Corrupt(at));
        }
        let mut body = vec![0; len as usize];
        file.read_exact(&mut body)?;
        Ok(body)
    }
}

impl Nodes for DiskTree {
    type Id = u64;

    fn root(&self) -> (u64, [u8; 32]) {
        self.root
    }

    /// Each node takes at least 9 bytes, so reading more than that many means shared nodes.
    fn most_loads(&self) -> Result<usize, VathiDbError> {
        let file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        Ok(usize::try_from(file.metadata()?.len() / 9).unwrap_or(usize::MAX))
    }

    /// Read the node at `at`, failing unless it hashes to `hash`.
    fn load(&self, at: u64, hash: &[u8; 32]) -> Result<Loaded<u64>, VathiDbError> {
        let body = self.read_body(at)?;
        let node = parse(&body).ok_or(VathiDbError::Corrupt(at))?;
        // Children are written before their parent, in order, and an inner node has a key.
        if let Loaded::Internal(keys, kids) = &node {
            let ordered = kids.windows(2).all(|w| w[0].0 < w[1].0);
            if keys.is_empty() || !ordered || kids.last().is_some_and(|k| k.0 >= at) {
                return Err(VathiDbError::Corrupt(at));
            }
        }
        let actual = match &node {
            Loaded::Leaf(keys, vals) => leaf_hash(keys, vals),
            Loaded::Internal(keys, kids) => {
                internal_hash(keys, &kids.iter().map(|k| k.1).collect::<Vec<_>>())
            }
        };
        match &actual == hash {
            true => Ok(node),
            false => Err(VathiDbError::Authentication),
        }
    }
}
